"""Vrent Flask routes for Databricks Apps.

Production mode expects Cosmos DB, Entra ID and Managed HSM configuration.
APIM must validate caller JWTs and overwrite all X-Vrent-* identity headers.
"""
import csv
import io
import logging
import os
import secrets
from datetime import datetime, timezone

from flask import (
    Blueprint, flash, jsonify, redirect, render_template, request,
    session, url_for,
)

from . import crypto, store
from .security import (
    require_employee, require_vendor, require_vendor_portal, vendor_identity,
)
from .integrations import (
    integration_status, publish_event, send_notification,
    submit_databricks_job,
)

bp = Blueprint("vrent", __name__)


def _utcnow():
    return datetime.now(timezone.utc).isoformat()


def token_id():
    return "VR-" + secrets.token_hex(16).upper()


def save_token(vendor_id, mobile, consent=False):
    """Create or reuse a vendor-scoped token; raw mobile is never stored in Cosmos."""
    fingerprint = crypto.fingerprint(mobile, vendor_id)
    existing = store.find_fingerprint(vendor_id, fingerprint)
    if existing:
        return existing, True

    token = token_id()
    encrypted = crypto.encrypt_value(mobile, token)
    record = {
        "id": token,
        "token": token,
        "vendor_id": vendor_id,
        "fingerprint": fingerprint,
        **encrypted,
        "consent": bool(consent),
        "created_at": _utcnow(),
    }
    store.save_vault(record)
    try:
        publish_event("token.created", {"vendor_id": vendor_id, "token": token})
    except Exception:
        logging.exception("Event publication failed for token %s", token)
        store.audit(vendor_id, "eventhub_publish_failed", token,
                    {"reason": "publish_failed"})
    return record, False


@bp.get("/")
def index():
    return render_template("index.html")


@bp.get("/health")
def health():
    return jsonify(
        status="healthy",
        mode=os.getenv("VR_MODE", "azure"),
        persistence="cosmos-db",
        integrations=integration_status(),
    )


@bp.get("/api/v1/health")
def api_health():
    return jsonify(status="ok", service="vrent-api", version="v1")


# ------------------------- Vendor browser portal -------------------------


# ------------------------- Vendor browser portal -------------------------

@bp.get("/vendor/login")
def vendor_login():
    return render_template("vendor_login.html")


@bp.post("/vendor/login")
def vendor_login_post():
    if os.getenv("VR_MODE", "azure").lower() != "dev":
        return redirect(url_for("vrent.vendor_oidc_login"))

    vendor = (request.form.get("vendor_id") or "").strip()
    if not vendor or len(vendor) > 80:
        flash("Enter a valid demo vendor ID.", "danger")
        return redirect(url_for("vrent.vendor_login"))

    session.clear()
    session["vendor_id"] = vendor
    session["role"] = "vendor"

    flash(
        "Demo vendor session started. Do not use demo login in production.",
        "info",
    )
    return redirect(url_for("vrent.vendor_portal"))


@bp.get("/vendor")
@require_vendor_portal
def vendor_portal():
    vendor = session.get("vendor_id")

    # Show only tokens belonging to the authenticated vendor.
    tokens = [
        row for row in store.all_vault()
        if row.get("vendor_id") == vendor
    ]

    return render_template(
        "vendor.html",
        tokens=tokens,
    )


@bp.post("/vendor/tokenize")
@require_vendor_portal
def vendor_tokenize_form():
    vendor = session.get("vendor_id")
    mobile = "".join(
        c for c in request.form.get("mobile", "") if c.isdigit()
    )[-10:]

    if not vendor or len(mobile) != 10:
        flash("Enter a valid 10-digit mobile number.", "danger")
        return redirect(url_for("vrent.vendor_portal"))

    consent = request.form.get("consent") == "yes"

    record, reused = save_token(vendor, mobile, consent)

    store.add_customer(
        vendor,
        request.form.get("email", "").strip(),
        request.form.get("display_name", "").strip(),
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
    uploaded = request.files.get("file")

    if not uploaded or not uploaded.filename:
        flash("Choose a CSV file.", "danger")
        return redirect(url_for("vrent.vendor_portal"))

    vendor = session.get("vendor_id")
    accepted = rejected = created = reused_count = 0

    try:
        raw_text = uploaded.stream.read().decode("utf-8-sig")
        reader = csv.DictReader(io.StringIO(raw_text))

        if not reader.fieldnames:
            raise ValueError("CSV must contain a header row.")

        for row in reader:
            mobile_raw = row.get("mobile") or row.get("phone") or ""
            mobile = "".join(
                c for c in str(mobile_raw) if c.isdigit()
            )[-10:]

            if len(mobile) != 10:
                rejected += 1
                continue

            consent = str(row.get("consent", "")).strip().lower() in {
                "yes", "true", "1", "y"
            }

            record, reused = save_token(vendor, mobile, consent)

            store.add_customer(
                vendor,
                str(row.get("email", "")).strip(),
                str(
                    row.get("display_name")
                    or row.get("name")
                    or ""
                ).strip(),
                record["token"],
            )

            accepted += 1
            reused_count += int(reused)
            created += int(not reused)

        try:
            publish_event("bulk.csv_processed", {
                "vendor_id": vendor,
                "accepted": accepted,
                "rejected": rejected,
            })
        except Exception:
            logging.exception("Bulk upload event publication failed")

        store.audit(vendor, "bulk_upload_completed", details={
            "accepted": accepted,
            "rejected": rejected,
            "created": created,
            "reused": reused_count,
        })

        flash(
            f"CSV processed: {accepted} accepted, {rejected} rejected "
            f"({created} new, {reused_count} reused).",
            "success",
        )

    except (UnicodeDecodeError, csv.Error, ValueError) as exc:
        flash(f"CSV processing failed: {exc}", "danger")

    except Exception:
        logging.exception("Vendor bulk upload failed")
        flash("Bulk upload failed. Check application logs.", "danger")

    return redirect(url_for("vrent.vendor_portal"))


@bp.post("/vendor/purchase")
@require_vendor_portal
def vendor_purchase():
    vendor = session.get("vendor_id")

    token = request.form.get("token", "").strip()
    store_name = request.form.get("store", "").strip()
    product = request.form.get("product", "").strip()

    try:
        quantity = int(request.form.get("quantity", "1"))
        unit_price = float(request.form.get("unit_price", "0"))
    except (TypeError, ValueError):
        flash("Invalid quantity or unit price.", "danger")
        return redirect(url_for("vrent.vendor_portal"))

    if not token or not store_name or not product:
        flash("Complete all purchase fields.", "danger")
        return redirect(url_for("vrent.vendor_portal"))

    if quantity < 1 or quantity > 100 or unit_price <= 0:
        flash("Enter a valid quantity and unit price.", "danger")
        return redirect(url_for("vrent.vendor_portal"))

    # Verify that the token belongs to this authenticated vendor.
    record = store.get_vault(token, vendor)

    if not record:
        flash(
            "Customer token not found for this vendor.",
            "danger",
        )
        return redirect(url_for("vrent.vendor_portal"))

    total = round(quantity * unit_price, 2)

    try:
        sale_id = store.add_sale({
            "token": record["token"],
            "vendor_id": vendor,
            "store": store_name[:128],
            "product": product[:256],
            "qty": quantity,
            "unit_price": unit_price,
            "total": total,
        })

        try:
            publish_event("purchase.recorded", {
                "vendor_id": vendor,
                "token": record["token"],
                "sale_id": sale_id,
                "total": total,
            })
        except Exception:
            logging.exception("Purchase event publication failed")
            store.audit(
                vendor,
                "eventhub_publish_failed",
                record["token"],
                {"event": "purchase.recorded"},
            )

        store.audit(
            vendor,
            "purchase_recorded",
            record["token"],
            {
                "sale_id": sale_id,
                "product": product[:256],
                "quantity": quantity,
                "total": total,
            },
        )

        flash(
            f"Purchase saved successfully. Total: ₹{total:.2f}",
            "success",
        )

    except Exception:
        logging.exception("Vendor purchase recording failed")
        flash("Purchase could not be saved. Check application logs.", "danger")

    return redirect(url_for("vrent.vendor_portal"))


# -------------------------- Employee portal ------------------------------

@bp.get("/employee")
def employee_landing():
    return render_template("employee.html")


@bp.post("/employee/demo-login")
def employee_demo_login():
    if os.getenv("VR_MODE", "azure").lower() != "dev":
        return redirect(url_for("vrent.employee_login"))
    session.clear()
    session["role"] = "employee"
    session["user"] = "local-demo-employee"
    return redirect(url_for("vrent.employee_dashboard"))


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
    return render_template("vault.html", records=store.all_vault())


@bp.get("/sales")
@require_employee
def sales_page():
    return render_template("sales.html", sales=store.sales())


@bp.route("/campaigns", methods=["GET", "POST"])
@require_employee
def campaigns_page():
    if request.method == "POST":
        try:
            campaign = {
                "name": request.form.get("name", "Campaign").strip() or "Campaign",
                "basis": request.form.get("basis", "single"),
                "rule": request.form.get("rule", "ge"),
                "threshold": float(request.form.get("threshold", 0)),
                "offer": request.form.get("offer", "10%"),
                "channel": request.form.get("channel", "mock"),
            }
            if campaign["basis"] not in {"single", "total"}:
                raise ValueError("Invalid purchase rule.")
            if campaign["rule"] not in {"eq", "ge", "gt"}:
                raise ValueError("Invalid amount condition.")
            if campaign["threshold"] <= 0:
                raise ValueError("Spend threshold must be positive.")

            candidates = store.campaign_candidates(
                campaign["basis"], campaign["rule"], campaign["threshold"]
            )
            eligible_tokens = {
                row["token"] for row in candidates if row["eligible"]
            }
            selected_tokens = set(request.form.getlist("selected_tokens"))
            if not selected_tokens:
                raise ValueError("Select at least one eligible customer.")
            if not selected_tokens.issubset(eligible_tokens):
                raise ValueError(
                    "Selection contains an ineligible customer or a customer without consent. Refresh the audience and try again."
                )

            campaign_id = store.create_campaign(campaign)
            job = submit_databricks_job(
                os.getenv("DATABRICKS_CAMPAIGN_JOB_ID"),
                {"campaign_id": campaign_id},
            )
            sent = 0
            for token in sorted(selected_tokens):
                if store.add_send(campaign_id, token):
                    sent += 1
                    # Mock only. Real provider delivery is not configured yet.
                    send_notification("mock", "", "Vrent offer " + campaign["offer"])

            store.finish_campaign(campaign_id, sent)
            store.audit(
                session.get("user", "employee"),
                "campaign_processed",
                details={
                    "campaign_id": campaign_id,
                    "selected": len(selected_tokens),
                    "sent": sent,
                    "job_submitted": bool(job.get("submitted")),
                },
            )
            flash(
                f"Campaign completed. {sent} mock notifications recorded. "
                f"Databricks job submitted: {bool(job.get('submitted'))}.",
                "success",
            )
        except (ValueError, TypeError) as exc:
            flash(str(exc), "danger")
        except Exception:
            logging.exception("Campaign processing failed")
            flash("Campaign processing failed. Check application logs.", "danger")
        return redirect(url_for("vrent.campaigns_page"))

    basis = request.args.get("basis", "single")
    rule = request.args.get("rule", "ge")
    try:
        threshold = float(request.args.get("threshold", "25000"))
        if basis not in {"single", "total"} or rule not in {"eq", "ge", "gt"} or threshold <= 0:
            raise ValueError
    except (TypeError, ValueError):
        basis, rule, threshold = "single", "ge", 25000.0

    candidates = store.campaign_candidates(basis, rule, threshold)
    return render_template(
        "campaigns.html",
        campaigns=store.campaigns(),
        history=store.send_history(),
        candidates=candidates,
        selected_basis=basis,
        selected_rule=rule,
        selected_threshold=threshold,
    )

@bp.post("/consent/<token>")
@require_employee
def consent(token):
    record = store.get_vault_by_token(token)
    if not record:
        flash("Token not found.", "danger")
        return redirect(url_for("vrent.vault"))

    enabled = request.form.get("consent") == "yes"
    store.set_consent(token, enabled, record["vendor_id"],
                      actor=session.get("user", "employee"))
    flash("Consent updated.", "success")
    return redirect(request.referrer or url_for("vrent.vault"))


@bp.get("/audit")
@require_employee
def audit_page():
    return render_template("audit.html", rows=store.audit_rows())


@bp.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("vrent.index"))


# ----------------------------- Entra ID OIDC -----------------------------

def _oidc_client(kind):
    import msal

    if kind == "vendor":
        client_id = os.getenv("VENDOR_CLIENT_ID", "").strip()
        client_secret = os.getenv("VENDOR_CLIENT_SECRET", "").strip()
        authority = os.getenv("VENDOR_AUTHORITY", "").strip()
    else:
        client_id = os.getenv("ENTRA_CLIENT_ID", "").strip()
        client_secret = os.getenv("ENTRA_CLIENT_SECRET", "").strip()
        tenant = os.getenv("ENTRA_TENANT_ID", "").strip()
        authority = f"https://login.microsoftonline.com/{tenant}" if tenant else ""

    if not all((client_id, client_secret, authority)):
        raise RuntimeError(f"{kind} Entra ID configuration is incomplete")

    return msal.ConfidentialClientApplication(
        client_id=client_id,
        authority=authority.rstrip("/"),
        client_credential=client_secret,
    )


@bp.get("/auth/employee/login")
def employee_login():
    try:
        flow = _oidc_client("employee").initiate_auth_code_flow(
            scopes=["email"],
            redirect_uri=os.getenv("ENTRA_REDIRECT_URI"),
        )
        if "auth_uri" not in flow:
            raise RuntimeError("Entra ID did not return an authorization URL")
        session["employee_auth_flow"] = flow
        return redirect(flow["auth_uri"])
    except Exception:
        logging.exception("Employee OIDC login failed")
        return jsonify(error="Employee sign-in is temporarily unavailable."), 503


@bp.get("/auth/employee/callback")
def employee_callback():
    try:
        flow = session.pop("employee_auth_flow", None)
        if not flow:
            return "Employee login session expired. Sign in again.", 401
        result = _oidc_client("employee").acquire_token_by_auth_code_flow(
            flow, request.args
        )
        if result.get("error"):
            logging.warning("Employee token acquisition failed: %s",
                            result.get("error_description"))
            return "Employee sign-in failed.", 401

        claims = result.get("id_token_claims") or {}
        roles = claims.get("roles") or []
        employee_role = os.getenv("ENTRA_EMPLOYEE_ROLE", "Vrent.Employee")
        admin_role = os.getenv("ENTRA_ADMIN_ROLE", "Vrent.Admin")
        if employee_role not in roles and admin_role not in roles:
            return "Employee role is not assigned.", 403

        session.clear()
        session["role"] = "admin" if admin_role in roles else "employee"
        session["user"] = claims.get("preferred_username") or claims.get("oid")
        session["tenant_id"] = claims.get("tid")
        return redirect(url_for("vrent.employee_dashboard"))
    except Exception:
        logging.exception("Employee OIDC callback failed")
        return "Employee sign-in failed.", 401


@bp.get("/auth/vendor/login")
def vendor_oidc_login():
    try:
        flow = _oidc_client("vendor").initiate_auth_code_flow(
            scopes=["email"],
            redirect_uri=os.getenv("VENDOR_REDIRECT_URI"),
        )
        if "auth_uri" not in flow:
            raise RuntimeError("Entra ID did not return an authorization URL")
        session["vendor_auth_flow"] = flow
        return redirect(flow["auth_uri"])
    except Exception:
        logging.exception("Vendor OIDC login failed")
        return jsonify(error="Vendor sign-in is temporarily unavailable."), 503


@bp.get("/auth/vendor/callback")
def vendor_oidc_callback():
    try:
        flow = session.pop("vendor_auth_flow", None)
        if not flow:
            return "Vendor login session expired. Sign in again.", 401

        result = _oidc_client("vendor").acquire_token_by_auth_code_flow(
            flow, request.args
        )
        if result.get("error"):
            logging.warning("Vendor token acquisition failed: %s",
                            result.get("error_description"))
            return "Vendor sign-in failed.", 401

        claims = result.get("id_token_claims") or {}
        guest_oid = claims.get("oid")
        tenant_id = claims.get("tid")
        expected_tenant = os.getenv("VENDOR_TENANT_ID", "").strip()
        if not guest_oid or not expected_tenant or tenant_id != expected_tenant:
            return "Invalid vendor identity.", 403

        vendor = store.get_vendor_by_identity(tenant_id, guest_oid)
        if not vendor or not vendor.get("active"):
            return "Vendor account is not registered or is inactive.", 403

        session.clear()
        session["vendor_id"] = vendor["vendor_id"]
        session["role"] = "vendor"
        session["user"] = claims.get("preferred_username") or guest_oid
        return redirect(url_for("vrent.vendor_portal"))
    except Exception:
        logging.exception("Vendor OIDC callback failed")
        return "Vendor sign-in failed.", 401


# ------------------------------ API routes -------------------------------

@bp.get("/api/v1/token/<token>")
@require_vendor
def api_token_metadata(token):
    vendor = vendor_identity()
    record = store.get_vault(token, vendor)
    if not record:
        return jsonify(error="Token not found."), 404
    return jsonify(
        token=record["token"],
        created_at=record.get("created_at"),
        consent=bool(record.get("consent")),
        encryption_algorithm=record.get("encryption_algorithm"),
    )


@bp.get("/api/v1/diagnostics/integrations")
@require_employee
def api_integration_diagnostics():
    return jsonify(integration_status())


@bp.post("/api/v1/tokenize")
@require_vendor
def api_tokenize():
    vendor = vendor_identity()
    body = request.get_json(silent=True) or {}
    mobile = "".join(c for c in str(body.get("mobile", "")) if c.isdigit())[-10:]
    if len(mobile) != 10:
        return jsonify(error="mobile must contain 10 digits"), 400
    record, reused = save_token(vendor, mobile, body.get("consent", False))
    return jsonify(
        token=record["token"],
        reused=reused,
        status="existing" if reused else "created",
    ), (200 if reused else 201)


@bp.post("/api/v1/detokenize")
@require_employee
def api_detokenize():
    """Detokenization is an employee/admin operation, never a vendor operation."""
    body = request.get_json(silent=True) or {}
    token = str(body.get("token", "")).strip()
    purpose = str(body.get("purpose", "")).strip()
    if not token or not purpose:
        return jsonify(error="token and purpose are required"), 400

    record = store.get_vault_by_token(token)
    if not record:
        return jsonify(error="Token not found."), 404
    if not record.get("consent"):
        return jsonify(error="Customer consent is required."), 403

    try:
        plaintext = crypto.decrypt_value(record)
    except Exception:
        logging.exception("Detokenization failed for token %s", token)
        store.audit(session.get("user", "employee"), "detokenize_failed",
                    token, {"purpose": purpose})
        return jsonify(error="Detokenization failed."), 503

    store.audit(session.get("user", "employee"), "detokenize",
                token, {"purpose": purpose})
    return jsonify(token=token, mobile=plaintext, purpose=purpose)


@bp.post("/api/v1/sale")
@require_vendor
def api_sale():
    vendor = vendor_identity()
    body = request.get_json(silent=True) or {}
    record = store.get_vault(str(body.get("token", "")), vendor)
    if not record:
        return jsonify(error="Token not found for this vendor."), 404

    try:
        quantity = int(body.get("quantity", 1))
        unit_price = float(body.get("unit_price", 0))
    except (TypeError, ValueError):
        return jsonify(error="Invalid quantity or unit_price."), 400
    if quantity < 1 or quantity > 100 or unit_price <= 0:
        return jsonify(error="Invalid quantity or unit_price."), 400

    total = quantity * unit_price
    sale_id = store.add_sale({
        "token": record["token"],
        "vendor_id": vendor,
        "store": str(body.get("store", "Vendor"))[:128],
        "product": str(body.get("product", "Item"))[:256],
        "qty": quantity,
        "unit_price": unit_price,
        "total": total,
    })
    return jsonify(sale_id=sale_id, total=total), 201


@bp.post("/api/v1/ingestion")
@require_vendor
def api_ingestion():
    vendor = vendor_identity()
    body = request.get_json(silent=True) or {}
    file_uri = str(body.get("file_uri", "")).strip()
    if not (file_uri.startswith("abfss://") or file_uri.startswith("/Volumes/")):
        return jsonify(error="file_uri must be an approved ADLS or Unity Catalog Volume URI"), 400

    job = submit_databricks_job(
        os.getenv("DATABRICKS_INGEST_JOB_ID"),
        {"vendor_id": vendor, "input_path": file_uri},
    )
    try:
        publish_event("ingestion.requested", {
            "vendor_id": vendor, "job_id": job.get("run_id")
        })
    except Exception:
        logging.exception("Ingestion event publication failed")
    return jsonify(
        status="accepted" if job.get("submitted") else "not_submitted",
        job=job,
    ), 202 if job.get("submitted") else 503
