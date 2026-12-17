import os, secrets, csv, io, logging
from datetime import datetime, timezone
from flask import Blueprint, render_template, request, jsonify, redirect, url_for, flash, session
from . import store, crypto
from .security import vendor_identity, require_vendor, require_employee, require_vendor_portal
from .integrations import publish_event, submit_databricks_job, send_notification, integration_status
bp=Blueprint("vrent",__name__)

def token_id(): return "VR-" + secrets.token_hex(16).upper()
def save_token(vendor,mobile,consent=False):
    fp=crypto.fingerprint(mobile,vendor)
    old=store.find_fingerprint(vendor,fp)
    if old:return old,True
    token=token_id()
    enc=crypto.encrypt_value(mobile,token)
    rec={"id":token,"token":token,"vendor_id":vendor,"fingerprint":fp,**enc,"consent":bool(consent),"created_at":datetime.now(timezone.utc).isoformat()}
    store.save_vault(rec)
    try: publish_event("token.created",{"vendor_id":vendor,"token":token})
    except Exception as e: store.audit(vendor,"eventhub_publish_failed",token,{"error":type(e).__name__})
    return rec,False

@bp.get("/")
def index():
    # Public landing page: never expose platform-wide customer or sales data here.
    return render_template("index.html")

@bp.get("/employee/dashboard")
@require_employee
def employee_dashboard():
    return render_template("employee_dashboard.html", stats=store.dashboard(),
        recent=store.all_vault()[:8], sales=store.sales()[:8])

@bp.get("/health")
def health():
    return jsonify(status="healthy",mode=os.getenv("VR_MODE","dev"),integrations=integration_status())

@bp.get("/vendor/login")
def vendor_login(): return render_template("vendor_login.html")

@bp.post("/vendor/login")
def vendor_login_post():
    if os.getenv("VR_MODE","dev") != "dev":
        return redirect(url_for("vrent.vendor_oidc_login"))
    vendor=(request.form.get("vendor_id") or "").strip()
    if not vendor or len(vendor)>80:
        flash("Enter a valid demo vendor ID.","danger")
        return redirect(url_for("vrent.vendor_login"))
    session.clear()
    session["vendor_id"]=vendor
    session["role"]="vendor"
    flash("Demo vendor session started. This is not production authentication.","info")
    return redirect(url_for("vrent.vendor_portal"))

@bp.get("/vendor")
@require_vendor_portal
def vendor_portal(): return render_template("vendor.html")
@bp.post("/vendor/tokenize")
@require_vendor_portal
def vendor_tokenize_form():
    vendor=session.get("vendor_id","demo-vendor")
    mobile="".join(ch for ch in request.form.get("mobile","") if ch.isdigit())[-10:]
    if len(mobile)!=10: flash("Enter a valid 10-digit demo mobile number.","danger");return redirect(url_for("vrent.vendor_portal"))
    rec,reused=save_token(vendor,mobile,request.form.get("consent")=="yes")
    store.add_customer(vendor,request.form.get("email",""),request.form.get("display_name",""),rec["token"])
    flash(("Existing token reused: " if reused else "New token created: ")+rec["token"],"success")
    return redirect(url_for("vrent.vendor_portal"))

@bp.post("/vendor/upload")
@require_vendor_portal
def vendor_upload():
    f=request.files.get("file")
    if not f: flash("Choose a CSV file.","danger");return redirect(url_for("vrent.vendor_portal"))
    vendor=session.get("vendor_id","demo-vendor"); count=0; errors=0
    text=f.stream.read().decode("utf-8-sig")
    reader=csv.DictReader(io.StringIO(text))
    for row in reader:
        mobile="".join(ch for ch in (row.get("mobile") or row.get("phone") or "") if ch.isdigit())[-10:]
        if len(mobile)!=10: errors+=1;continue
        save_token(vendor,mobile,(row.get("consent","").lower() in ("yes","true","1")))
        count+=1
    # CSV is tokenized inside the backend. Never pass the raw CSV or mobile values to Spark.
    try: publish_event("bulk.csv_processed", {"vendor_id":vendor,"accepted":count,"rejected":errors})
    except Exception as e: store.audit(vendor,"eventhub_publish_failed",details={"error":type(e).__name__})
    flash(f"CSV processed by the backend: {count} accepted, {errors} rejected. Raw PII was not sent to Databricks.","info")
    return redirect(url_for("vrent.vendor_portal"))

@bp.get("/vault")
@require_employee
def vault(): return render_template("vault.html",records=store.all_vault())
@bp.get("/sales")
@require_employee
def sales_page(): return render_template("sales.html",sales=store.sales())
@bp.get("/campaigns")
@bp.post("/campaigns")
@require_employee
def campaigns_page():
    if request.method=="POST":
        r={"name":request.form.get("name","Campaign"),"basis":request.form.get("basis","single"),
           "rule":request.form.get("rule","ge"),"threshold":float(request.form.get("threshold",0)),
           "offer":request.form.get("offer","10%"),"channel":request.form.get("channel","mock")}
        cid=store.create_campaign(r)
        job=submit_databricks_job(os.getenv("DATABRICKS_CAMPAIGN_JOB_ID"),{"campaign_id":cid})
        audience=store.eligible(r["basis"],r["rule"],r["threshold"]);sent=0
        for item in audience:
            if store.add_send(cid,item["token"]):
                sent+=1
                # No PII is placed in the notebook or event message. Provider integration
                # requires a separately authorized contact-resolution step.
                send_notification("mock","","Vrent offer "+r["offer"])
        store.finish_campaign(cid,sent)
        store.audit("employee","campaign_processed",details={"campaign_id":cid,"job":job,"sent":sent})
        flash(f"Campaign completed. {sent} mock notifications. Databricks submitted: {job.get('submitted')}.","success")
        return redirect(url_for("vrent.campaigns_page"))
    return render_template("campaigns.html",campaigns=store.campaigns(),history=store.send_history())
@bp.post("/consent/<token>")
@require_employee
def consent(token):
    rec=next((r for r in store.all_vault() if r.get("token")==token),None)
    if not rec: flash("Token not found.","danger"); return redirect(url_for("vrent.vault"))
    store.set_consent(token,request.form.get("consent")=="yes",rec.get("vendor_id"))
    flash("Consent updated.","success");return redirect(request.referrer or url_for("vrent.vault"))
@bp.get("/audit")
@require_employee
def audit_page(): return render_template("audit.html",rows=store.audit_rows())
@bp.get("/employee")
def employee(): return render_template("employee.html")
@bp.post("/employee/demo-login")
def employee_demo_login():
    if os.getenv("VR_MODE","dev")!="dev": return redirect(url_for("vrent.employee_login"))
    session.clear()
    session["role"]="employee";session["user"]="local-demo-employee"
    return redirect(url_for("vrent.employee_dashboard"))
@bp.get("/logout")
def logout():session.clear();return redirect(url_for("vrent.index"))

# OIDC login flows. Configure separate app registrations and redirect URIs in Entra.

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
        client_credential=client_secret
    )


@bp.get("/auth/employee/login")
def employee_login():
    try:
        flow = _oidc_client("employee").initiate_auth_code_flow(
            scopes=["email"],
            redirect_uri=os.getenv("ENTRA_REDIRECT_URI")
        )

        if "auth_uri" not in flow:
            raise ValueError(str(flow))

        session["employee_auth_flow"] = flow
        return redirect(flow["auth_uri"])

    except Exception as e:
        logging.exception("Employee OIDC login failed")
        return jsonify(
            error="Employee OIDC login failed",
            detail=str(e),
            exception=type(e).__name__
        ), 503


@bp.get("/auth/employee/callback")
def employee_callback():
    try:
        flow = session.pop("employee_auth_flow", None)
        if not flow:
            return "Employee login session expired. Sign in again.", 401

        result = _oidc_client("employee").acquire_token_by_auth_code_flow(
            flow, request.args
        )

        if "error" in result:
            logging.error("Employee token error: %s", result.get("error_description"))
            return jsonify(
                error="Employee sign-in failed",
                detail=result.get("error_description")
            ), 401

        claims = result.get("id_token_claims", {})
        roles = claims.get("roles", [])

        employee_role = os.getenv("ENTRA_EMPLOYEE_ROLE", "Vrent.Employee")
        admin_role = os.getenv("ENTRA_ADMIN_ROLE", "Vrent.Admin")

        if employee_role not in roles and admin_role not in roles:
            return "Employee role is not assigned.", 403

        session.clear()
        session["role"] = "admin" if admin_role in roles else "employee"
        session["user"] = claims.get("preferred_username") or claims.get("oid")

        return redirect(url_for("vrent.employee_dashboard"))

    except Exception as e:
        logging.exception("Employee OIDC callback failed")
        return jsonify(
            error="Employee callback failed",
            detail=str(e),
            exception=type(e).__name__
        ), 401

@bp.get("/auth/vendor/login")
def vendor_oidc_login():
    try:
        flow = _oidc_client("vendor").initiate_auth_code_flow(
            scopes=["email"],
            redirect_uri=os.getenv("VENDOR_REDIRECT_URI")
        )

        if "auth_uri" not in flow:
            raise ValueError(str(flow))

        session["vendor_auth_flow"] = flow
        return redirect(flow["auth_uri"])

    except Exception as e:
        logging.exception("Vendor OIDC login failed")
        return jsonify(
            error="Vendor OIDC login failed",
            detail=str(e),
            exception=type(e).__name__
        ), 503


@bp.get("/auth/vendor/callback")

@bp.get("/api/v1/health")
def api_health():
    return jsonify(status="ok",service="vrent-api",version="v1")

@bp.get("/api/v1/token/<token>")
@require_vendor
def api_token_metadata(token):
    vendor=vendor_identity(); rec=store.get_vault(token,vendor)
    if not rec: return jsonify(error="token not found"),404
    return jsonify(token=rec["token"],created_at=rec.get("created_at"),consent=bool(rec.get("consent")),encryption_algorithm=rec.get("encryption_algorithm"))

@bp.get("/api/v1/diagnostics/integrations")
@require_employee
def api_integration_diagnostics():
    # Never returns endpoints, credentials, key identifiers or secret values.
    return jsonify(integration_status())

# APIM-facing APIs: APIM validates OAuth/JWT, strips untrusted headers and injects trusted identity.
@bp.post("/api/v1/tokenize")
@require_vendor
def api_tokenize():
    vendor=vendor_identity();body=request.get_json(silent=True) or {}
    mobile="".join(ch for ch in str(body.get("mobile","")) if ch.isdigit())[-10:]
    if len(mobile)!=10:return jsonify(error="mobile must contain 10 digits"),400
    rec,reused=save_token(vendor,mobile,body.get("consent",False))
    return jsonify(token=rec["token"],reused=reused,status="existing" if reused else "created"),(200 if reused else 201)
@bp.post("/api/v1/detokenize")
@require_vendor
def api_detokenize():
    vendor=vendor_identity();body=request.get_json(silent=True) or {};rec=store.get_vault(body.get("token",""),vendor)
    if not rec or rec["vendor_id"]!=vendor:return jsonify(error="token not found for this vendor"),404
    if not body.get("purpose"):return jsonify(error="purpose is required"),400
    if not rec["consent"]:return jsonify(error="consent required"),403
    try:plain=crypto.decrypt_value(rec)
    except Exception:return jsonify(error="decryption failed"),503
    store.audit(vendor,"detokenize",rec["token"],{"purpose":body["purpose"]})
    return jsonify(token=rec["token"],mobile=plain,purpose=body["purpose"])
@bp.post("/api/v1/sale")
@require_vendor
def api_sale():
    vendor=vendor_identity();body=request.get_json(silent=True) or {};rec=store.get_vault(body.get("token",""),vendor)
    if not rec or rec["vendor_id"]!=vendor:return jsonify(error="token not found"),404
    qty=int(body.get("quantity",1));price=float(body.get("unit_price",0))
    if qty<1 or qty>100 or price<=0:return jsonify(error="invalid quantity or unit_price"),400
    sid=store.add_sale({"token":rec["token"],"vendor_id":vendor,"store":body.get("store","Vendor"),
        "product":body.get("product","Item"),"qty":qty,"unit_price":price,"total":qty*price})
    return jsonify(sale_id=sid,total=qty*price),201
@bp.post("/api/v1/ingestion")
@require_vendor
def api_ingestion():
    vendor=vendor_identity();body=request.get_json(silent=True) or {}
    file_uri=str(body.get("file_uri", ""))
    if not (file_uri.startswith("abfss://") or file_uri.startswith("/Volumes/")):
        return jsonify(error="file_uri must be an approved ADLS Gen2 or Unity Catalog Volume URI"),400
    job=submit_databricks_job(os.getenv("DATABRICKS_INGEST_JOB_ID"),{"vendor_id":vendor,"input_path":file_uri})
    try: publish_event("ingestion.requested",{"vendor_id":vendor,"job_id":job.get("run_id")})
    except Exception as e: store.audit(vendor,"eventhub_publish_failed",details={"error":type(e).__name__})
    return jsonify(status="accepted" if job.get("submitted") else "not_submitted",job=job),202 if job.get("submitted") else 503

#hsm
@bp.get("/api/v1/diagnostics/hsm-wrap")
@require_employee
def hsm_wrap_diagnostic():
    try:
        import os
        import secrets
        from flask import jsonify
        from azure.identity import ClientSecretCredential
        from azure.keyvault.keys import KeyClient
        from azure.keyvault.keys.crypto import (
            CryptographyClient,
            KeyWrapAlgorithm
        )

        credential = ClientSecretCredential(
            os.environ["AZURE_TENANT_ID"],
            os.environ["AZURE_CLIENT_ID"],
            os.environ["AZURE_CLIENT_SECRET"]
        )

        client = KeyClient(
            vault_url=os.environ["MANAGED_HSM_URL"],
            credential=credential
        )

        key = client.get_key("vrent-dek-rsa-key")

        crypto = CryptographyClient(key, credential)

        original_dek = secrets.token_bytes(32)

        wrapped = crypto.wrap_key(
            KeyWrapAlgorithm.rsa_oaep_256,
            original_dek
        )

        unwrapped = crypto.unwrap_key(
            KeyWrapAlgorithm.rsa_oaep_256,
            wrapped.encrypted_key
        )

        return jsonify({
            "status": "success",
            "key_name": key.name,
            "key_type": key.key_type,
            "algorithm": "RSA-OAEP-256",
            "dek_size": len(original_dek),
            "wrap_unwrap": "passed",
            "data_matches": original_dek == unwrapped.key
        })

    except Exception as e:
        logging.exception("HSM wrap/unwrap diagnostic failed")
        return jsonify({
            "status": "failed",
            "error": type(e).__name__,
            "detail": str(e)
        }), 503


#encrpyt

@bp.get("/api/v1/diagnostics/encryption")
@require_employee
def encryption_diagnostic():
    try:
        from vrent_app.crypto import encrypt_value, decrypt_value

        original = "VRENT-HSM-TEST-CUSTOMER-987654"
        token = "vrent-hsm-test-token"

        encrypted = encrypt_value(original, token)

        record = {
            "token": token,
            **encrypted
        }

        decrypted = decrypt_value(record)

        return jsonify({
            "status": "success",
            "data_encryption": encrypted["encryption_algorithm"],
            "key_id": encrypted["key_id"],
            "encryption_test": "passed",
            "decryption_test": "passed",
            "data_matches": original == decrypted
        })

    except Exception as e:
        logging.exception("Encryption diagnostic failed")
        return jsonify({
            "status": "failed",
            "error": type(e).__name__,
            "detail": str(e)
        }), 503
