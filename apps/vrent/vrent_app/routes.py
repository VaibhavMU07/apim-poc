
import os
import secrets
import csv
import io
import logging

from datetime import datetime, timezone
from flask import (
    Blueprint,
    render_template,
    request,
    jsonify,
    redirect,
    url_for,
    flash,
    session,
)

from . import store, crypto
from .security import (
    vendor_identity,
    employee_identity,
    require_vendor,
    require_employee,
    require_employee_api,
    require_vendor_portal,
)
from .integrations import (
    publish_event,
    submit_databricks_job,
    send_notification,
    integration_status,
)

bp = Blueprint("vrent", __name__)


def token_id():
    return "VR-" + secrets.token_hex(16).upper()


def save_token(vendor, mobile, consent=False):
    fingerprint = crypto.fingerprint(mobile, vendor)

    existing = store.find_fingerprint(vendor, fingerprint)
    if existing:
        return existing, True

    token = token_id()
    encrypted = crypto.encrypt_value(mobile, token)

    record = {
        "id": token,
        "token": token,
        "vendor_id": vendor,
        "fingerprint": fingerprint,
        **encrypted,
        "consent": bool(consent),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }

    store.save_vault(record)

    try:
        publish_event(
            "token.created",
            {"vendor_id": vendor, "token": token},
        )
    except Exception as exc:
        store.audit(
            vendor,
            "eventhub_publish_failed",
            token,
            {"error": type(exc).__name__},
        )

    return record, False


# --------------------------------------------------
# PUBLIC LANDING PAGE
# --------------------------------------------------

@bp.get("/")
def index():
    return render_template("index.html")


@bp.get("/health")
def health():
    return jsonify(
        status="healthy",
        mode=os.getenv("VR_MODE", "azure"),
        integrations=integration_status(),
    )


@bp.get("/api/v1/health")
def api_health():
    return jsonify(
        status="ok",
        service="vrent-api",
        version="v1",
    )


# --------------------------------------------------
# EMPLOYEE PORTAL
# --------------------------------------------------

@bp.get("/employee")
def employee():
    return render_template("employee.html")


@bp.get("/employee/dashboard")
@require_employee
def employee_dashboard():
    return render_template(
        "employee_dashboard.html",
        stats=store.dashboard(),
        recent=store.all_vault()[:8],
        sales=store.sales()[:8],
    )


@bp.get("/vault")
@require_employee
def vault():
    return render_template(
        "vault.html",
        records=store.all_vault(),
    )


@bp.get("/sales")
@require_employee
def sales_page():
    return render_template(
        "sales.html",
        sales=store.sales(),
    )


@bp.get("/campaigns")
@bp.post("/campaigns")
@require_employee
def campaigns_page():
    if request.method == "POST":
        record = {
            "name": request.form.get("name", "Campaign"),
            "basis": request.form.get("basis", "single"),
            "rule": request.form.get("rule", "ge"),
            "threshold": float(request.form.get("threshold", 0)),
            "offer": request.form.get("offer", "10%"),
            "channel": request.form.get("channel", "mock"),
        }

        campaign_id = store.create_campaign(record)

        job = submit_databricks_job(
            os.getenv("DATABRICKS_CAMPAIGN_JOB_ID"),
            {"campaign_id": campaign_id},
        )

        audience = store.eligible(
            record["basis"],
            record["rule"],
            record["threshold"],
        )

        sent = 0

        for item in audience:
            if store.add_send(campaign_id, item["token"]):
                sent += 1

                # Contact resolution and notification delivery
                # require a separately authorized contact workflow.
                send_notification(
                    "mock",
                    "",
                    "Vrent offer " + record["offer"],
                )

        store.finish_campaign(campaign_id, sent)

        store.audit(
            "employee",
            "campaign_processed",
            details={
                "campaign_id": campaign_id,
                "job": job,
                "sent": sent,
            },
        )

        flash(
            f"Campaign completed. {sent} mock notifications. "
            f"Databricks submitted: {job.get('submitted')}.",
            "success",
        )

        return redirect(url_for("vrent.campaigns_page"))

    return render_template(
        "campaigns.html",
        campaigns=store.campaigns(),
        history=store.send_history(),
    )


@bp.post("/consent/<token>")
@require_employee
def consent(token):
    record = store.get_vault_by_token(token)

    if not record:
        flash("Token not found.", "danger")
        return redirect(url_for("vrent.vault"))

    store.set_consent(
        token,
        request.form.get("consent") == "yes",
        record.get("vendor_id"),
    )

    flash("Consent updated.", "success")
    return redirect(request.referrer or url_for("vrent.vault"))


@bp.get("/audit")
@require_employee
def audit_page():
    return render_template(
        "audit.html",
        rows=store.audit_rows(),
    )


# --------------------------------------------------
# VENDOR PORTAL
# --------------------------------------------------

@bp.get("/vendor/login")
def vendor_login():
    return render_template("vendor_login.html")


@bp.post("/vendor/login")
def vendor_login_post():
    if os.getenv("VR_MODE", "azure").lower() == "azure":
        return redirect(url_for("vrent.vendor_oidc_login"))

    vendor = (request.form.get("vendor_id") or "").strip()

    if not vendor or len(vendor) > 80:
        flash("Enter a valid demo vendor ID.", "danger")
        return redirect(url_for("vrent.vendor_login"))

    session.clear()
    session["vendor_id"] = vendor
    session["role"] = "vendor"

    flash(
        "Demo vendor session started. This is not production authentication.",
        "info",
    )

    return redirect(url_for("vrent.vendor_portal"))


@bp.get("/vendor")
@require_vendor_portal
def vendor_portal():
    return render_template("vendor.html")


@bp.post("/vendor/tokenize")
@require_vendor_portal
def vendor_tokenize_form():
    vendor = session.get("vendor_id")

    mobile = "".join(
        ch for ch in request.form.get("mobile", "")
        if ch.isdigit()
    )[-10:]

    if len(mobile) != 10:
        flash("Enter a valid 10-digit mobile number.", "danger")
        return redirect(url_for("vrent.vendor_portal"))

    record, reused = save_token(
        vendor,
        mobile,
        request.form.get("consent") == "yes",
    )

    store.add_customer(
        vendor,
        request.form.get("email", ""),
        request.form.get("display_name", ""),
        record["token"],
    )

    flash(
        ("Existing token reused: " if reused else "New token created: ")
        + record["token"],
        "success",
    )

    return redirect(url_for("vrent.vendor_portal"))


@bp.post("/vendor/upload")
@require_vendor_portal
def vendor_upload():
    uploaded_file = request.files.get("file")

    if not uploaded_file:
        flash("Choose a CSV file.", "danger")
        return redirect(url_for("vrent.vendor_portal"))

    vendor = session.get("vendor_id")
    count = 0
    errors = 0

    try:
        content = uploaded_file.stream.read().decode("utf-8-sig")
        reader = csv.DictReader(io.StringIO(content))

        for row in reader:
            mobile = "".join(
                ch for ch in (
                    row.get("mobile") or row.get("phone") or ""
                )
                if ch.isdigit()
            )[-10:]

            if len(mobile) != 10:
                errors += 1
                continue

            save_token(
                vendor,
                mobile,
                (row.get("consent", "").lower() in ("yes", "true", "1")),
            )

            count += 1

    except Exception:
        logging.exception("Vendor CSV processing failed")
        flash("CSV processing failed. Check the file format.", "danger")
        return redirect(url_for("vrent.vendor_portal"))

    try:
        publish_event(
            "bulk.csv_processed",
            {
                "vendor_id": vendor,
                "accepted": count,
                "rejected": errors,
            },
        )
    except Exception as exc:
        store.audit(
            vendor,
            "eventhub_publish_failed",
            details={"error": type(exc).__name__},
        )

    flash(
        f"CSV processed: {count} accepted, {errors} rejected. "
        "Raw mobile values were not sent to Databricks.",
        "info",
    )

    return redirect(url_for("vrent.vendor_portal"))


# --------------------------------------------------
# LOGOUT
# --------------------------------------------------

@bp.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("vrent.index"))


# --------------------------------------------------
# EMPLOYEE ENTRA ID OIDC
# --------------------------------------------------

def _oidc_client(kind):
    import msal

    if kind == "vendor":
        client_id = os.getenv("VENDOR_CLIENT_ID", "").strip()
        client_secret = os.getenv("VENDOR_CLIENT_SECRET", "").strip()
        authority = os.getenv("VENDOR_AUTHORITY", "").strip()
    else:
        client_id = os.getenv("ENTRA_CLIENT_ID", "").strip()
        client_secret = os.getenv("ENTRA_CLIENT_SECRET", "").strip()
        tenant_id = os.getenv("ENTRA_TENANT_ID", "").strip()

        authority = (
            f"https://login.microsoftonline.com/{tenant_id}"
            if tenant_id else ""
        )

    missing = []

    if not client_id:
        missing.append("client ID")
    if not client_secret:
        missing.append("client secret")
    if not authority:
        missing.append("authority")

    if missing:
        raise ValueError(
            f"{kind} OIDC missing configuration: {', '.join(missing)}"
        )

    return msal.ConfidentialClientApplication(
        client_id=client_id,
        authority=authority.rstrip("/"),
        client_credential=client_secret,
    )


@bp.post("/employee/demo-login")
def employee_demo_login():
    if os.getenv("VR_MODE", "azure").lower() == "azure":
        return redirect(url_for("vrent.employee_login"))

    session.clear()
    session["role"] = "employee"
    session["user"] = "local-demo-employee"

    return redirect(url_for("vrent.employee_dashboard"))


@bp.get("/auth/employee/login")
def employee_login():
    try:
        flow = _oidc_client("employee").initiate_auth_code_flow(
            scopes=["email"],
            redirect_uri=os.getenv("ENTRA_REDIRECT_URI"),
        )

        if "auth_uri" not in flow:
            raise ValueError(str(flow))

        session["employee_auth_flow"] = flow
        return redirect(flow["auth_uri"])

    except Exception as exc:
        logging.exception("Employee OIDC login failed")

        return jsonify(
            error="Employee OIDC login failed",
            detail=str(exc),
            exception=type(exc).__name__,
        ), 503


@bp.get("/auth/employee/callback")
def employee_callback():
    try:
        flow = session.pop("employee_auth_flow", None)

        if not flow:
            return "Employee login session expired. Sign in again.", 401

        result = _oidc_client("employee").acquire_token_by_auth_code_flow(
            flow,
            request.args,
        )

        if "error" in result:
            logging.error(
                "Employee token error: %s",
                result.get("error_description"),
            )

            return jsonify(
                error="Employee sign-in failed",
                detail=result.get("error_description"),
            ), 401

        claims = result.get("id_token_claims", {})
        roles = claims.get("roles", [])

        employee_role = os.getenv(
            "ENTRA_EMPLOYEE_ROLE",
            "Vrent.Employee",
        )
        admin_role = os.getenv(
            "ENTRA_ADMIN_ROLE",
            "Vrent.Admin",
        )

        if employee_role not in roles and admin_role not in roles:
            return "Employee role is not assigned.", 403

        session.clear()
        session["role"] = (
            "admin" if admin_role in roles else "employee"
        )
        session["user"] = (
            claims.get("preferred_username")
            or claims.get("oid")
        )

        return redirect(url_for("vrent.employee_dashboard"))

    except Exception as exc:
        logging.exception("Employee OIDC callback failed")

        return jsonify(
            error="Employee callback failed",
            detail=str(exc),
            exception=type(exc).__name__,
        ), 401


# --------------------------------------------------
# VENDOR ENTRA ID B2B OIDC
# --------------------------------------------------

@bp.get("/auth/vendor/login")
def vendor_oidc_login():
    try:
        flow = _oidc_client("vendor").initiate_auth_code_flow(
            scopes=["email"],
            redirect_uri=os.getenv("VENDOR_REDIRECT_URI"),
        )

        if "auth_uri" not in flow:
            raise ValueError(str(flow))

        session["vendor_auth_flow"] = flow
        return redirect(flow["auth_uri"])

    except Exception as exc:
        logging.exception("Vendor OIDC login failed")

        return jsonify(
            error="Vendor OIDC login failed",
            detail=str(exc),
            exception=type(exc).__name__,
        ), 503


@bp.get("/auth/vendor/callback")
def vendor_callback():
    try:
        flow = session.pop("vendor_auth_flow", None)

        if not flow:
            return "Vendor login session expired. Sign in again.", 401

        result = _oidc_client("vendor").acquire_token_by_auth_code_flow(
            flow,
            request.args,
        )

        if "error" in result:
            logging.error(
                "Vendor token error: %s",
                result.get("error_description"),
            )

            return jsonify(
                error="Vendor sign-in failed",
                detail=result.get("error_description"),
            ), 401

        claims = result.get("id_token_claims", {})
        tenant_id = claims.get("tid")
        object_id = claims.get("oid")

        if not tenant_id or not object_id:
            return "Vendor identity claims are missing.", 403

        vendor_record = store.get_vendor_by_identity(
            tenant_id,
            object_id,
        )

        if not vendor_record:
            return "This account is not registered as an active vendor.", 403

        vendor_id = vendor_record.get("vendor_id")

        if not vendor_id:
            return "Vendor account mapping is incomplete.", 403

        session.clear()
        session["role"] = "vendor"
        session["vendor_id"] = str(vendor_id)
        session["user"] = (
            claims.get("preferred_username")
            or object_id
        )

        return redirect(url_for("vrent.vendor_portal"))

    except Exception as exc:
        logging.exception("Vendor OIDC callback failed")

        return jsonify(
            error="Vendor callback failed",
            detail=str(exc),
            exception=type(exc).__name__,
        ), 401


# --------------------------------------------------
# API: EMPLOYEE DIAGNOSTICS
# --------------------------------------------------

@bp.get("/api/v1/diagnostics/integrations")
@require_employee
def api_integration_diagnostics():
    return jsonify(integration_status())


# --------------------------------------------------
# API: VENDOR TOKENIZATION
# --------------------------------------------------

@bp.get("/api/v1/token/<token>")
@require_vendor
def api_token_metadata(token):
    vendor = vendor_identity()
    record = store.get_vault(token, vendor)

    if not record:
        return jsonify(error="token not found"), 404

    return jsonify(
        token=record["token"],
        created_at=record.get("created_at"),
        consent=bool(record.get("consent")),
        encryption_algorithm=record.get("encryption_algorithm"),
    )


@bp.post("/api/v1/tokenize")
@require_vendor
def api_tokenize():
    vendor = vendor_identity()
    body = request.get_json(silent=True) or {}

    mobile = "".join(
        ch for ch in str(body.get("mobile", ""))
        if ch.isdigit()
    )[-10:]

    if len(mobile) != 10:
        return jsonify(error="mobile must contain 10 digits"), 400

    record, reused = save_token(
        vendor,
        mobile,
        body.get("consent", False),
    )

    return jsonify(
        token=record["token"],
        reused=reused,
        status="existing" if reused else "created",
    ), 200 if reused else 201


# --------------------------------------------------
# API: EMPLOYEE-ONLY DETOKENIZATION
# --------------------------------------------------

@bp.post("/api/v1/detokenize")
@require_employee_api
def api_detokenize():
    body = request.get_json(silent=True) or {}

    token = str(body.get("token", "")).strip()
    purpose = str(body.get("purpose", "")).strip()

    if not token:
        return jsonify(error="token is required"), 400

    if not purpose or len(purpose) > 500:
        return jsonify(error="valid purpose is required"), 400

    record = store.get_vault_by_token(token)

    if not record:
        return jsonify(error="token not found"), 404

    if not record.get("consent"):
        return jsonify(error="consent required"), 403

    try:
        plaintext = crypto.decrypt_value(record)
    except Exception:
        logging.exception("Employee detokenization failed")
        return jsonify(error="decryption failed"), 503

    identity = employee_identity() or {}
    actor = identity.get("user") or "employee"

    store.audit(
        actor,
        "detokenize",
        token,
        {
            "purpose": purpose,
            "vendor_id": record.get("vendor_id"),
            "role": identity.get("role"),
        },
    )

    return jsonify(
        token=token,
        mobile=plaintext,
        purpose=purpose,
    )


# --------------------------------------------------
# API: VENDOR SALES
# --------------------------------------------------

@bp.post("/api/v1/sale")
@require_vendor
def api_sale():
    vendor = vendor_identity()
    body = request.get_json(silent=True) or {}

    record = store.get_vault(
        body.get("token", ""),
        vendor,
    )

    if not record or record.get("vendor_id") != vendor:
        return jsonify(error="token not found"), 404

    try:
        quantity = int(body.get("quantity", 1))
        unit_price = float(body.get("unit_price", 0))
    except (TypeError, ValueError):
        return jsonify(error="invalid quantity or unit_price"), 400

    if quantity < 1 or quantity > 100 or unit_price <= 0:
        return jsonify(error="invalid quantity or unit_price"), 400

    total = quantity * unit_price

    sale_id = store.add_sale({
        "token": record["token"],
        "vendor_id": vendor,
        "store": body.get("store", "Vendor"),
        "product": body.get("product", "Item"),
        "qty": quantity,
        "unit_price": unit_price,
        "total": total,
    })

    return jsonify(
        sale_id=sale_id,
        total=total,
    ), 201


# --------------------------------------------------
# API: VENDOR DATA INGESTION
# --------------------------------------------------

@bp.post("/api/v1/ingestion")
@require_vendor
def api_ingestion():
    vendor = vendor_identity()
    body = request.get_json(silent=True) or {}

    file_uri = str(body.get("file_uri", ""))

    if not (
        file_uri.startswith("abfss://")
        or file_uri.startswith("/Volumes/")
    ):
        return jsonify(
            error="file_uri must be an approved ADLS Gen2 or Unity Catalog Volume URI"
        ), 400

    job = submit_databricks_job(
        os.getenv("DATABRICKS_INGEST_JOB_ID"),
        {
            "vendor_id": vendor,
            "input_path": file_uri,
        },
    )

    try:
        publish_event(
            "ingestion.requested",
            {
                "vendor_id": vendor,
                "job_id": job.get("run_id"),
            },
        )
    except Exception as exc:
        store.audit(
            vendor,
            "eventhub_publish_failed",
            details={"error": type(exc).__name__},
        )

    return jsonify(
        status="accepted" if job.get("submitted") else "not_submitted",
        job=job,
    ), 202 if job.get("submitted") else 503
