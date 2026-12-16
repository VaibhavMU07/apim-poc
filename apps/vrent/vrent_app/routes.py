import os, secrets, csv, io
from flask import Blueprint, render_template, request, jsonify, redirect, url_for, flash, session
from . import store, crypto
from .security import vendor_identity, require_vendor, require_employee, require_vendor_portal
from .integrations import persist_vault, publish_event, submit_databricks_job, send_notification
bp=Blueprint("vrent",__name__)

def token_id(): return "VR-" + secrets.token_hex(16).upper()
def save_token(vendor,mobile,consent=False):
    fp=crypto.fingerprint(mobile,vendor)
    old=store.find_fingerprint(vendor,fp)
    if old:return old,True
    token=token_id()
    enc=crypto.encrypt_value(mobile,token)
    rec={"id":token,"token":token,"vendor_id":vendor,"fingerprint":fp,**enc,"consent":bool(consent)}
    store.save_vault(rec)
    try:persist_vault(rec)
    except Exception as e: store.audit(vendor,"cosmos_write_failed",token,{"error":str(e)[:300]})
    publish_event("token.created",{"vendor_id":vendor,"token":token})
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
    return jsonify(status="healthy",mode=os.getenv("VR_MODE","dev"),
        crypto="managed-hsm" if os.getenv("HSM_KEY_ID") else "dev-local-kek",
        cosmos="configured" if os.getenv("COSMOS_ENDPOINT") else "local-sqlite")

@bp.get("/vendor/login")
def vendor_login(): return render_template("vendor_login.html")

@bp.post("/vendor/login")
def vendor_login_post():
    if os.getenv("VR_MODE","dev") != "dev":
        return "Configure Entra External ID / OIDC for vendor portal sign-in before Azure use.", 403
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
    job=submit_databricks_job(os.getenv("DATABRICKS_INGEST_JOB_ID"),{"vendor_id":vendor,"rows":count})
    flash(f"CSV processed in lab: {count} accepted, {errors} rejected. Databricks job submitted: {job.get('submitted')}.","info")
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
    store.set_consent(token,request.form.get("consent")=="yes")
    flash("Consent updated.","success");return redirect(request.referrer or url_for("vrent.vault"))
@bp.get("/audit")
@require_employee
def audit_page(): return render_template("audit.html",rows=store.audit_rows())
@bp.get("/employee")
def employee(): return render_template("employee.html")
@bp.post("/employee/demo-login")
def employee_login():
    if os.getenv("VR_MODE","dev")!="dev": return "Configure Entra ID OIDC before enabling employee login.",403
    session.clear()
    session["role"]="employee";session["user"]="local-demo-employee"
    return redirect(url_for("vrent.employee_dashboard"))
@bp.get("/logout")
def logout():session.clear();return redirect(url_for("vrent.index"))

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
    vendor=vendor_identity();body=request.get_json(silent=True) or {};rec=store.get_vault(body.get("token",""))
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
    vendor=vendor_identity();body=request.get_json(silent=True) or {};rec=store.get_vault(body.get("token",""))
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
    job=submit_databricks_job(os.getenv("DATABRICKS_INGEST_JOB_ID"),{"vendor_id":vendor,"file_uri":body.get("file_uri","")})
    publish_event("ingestion.requested",{"vendor_id":vendor,"file_uri":body.get("file_uri","")})
    return jsonify(status="accepted",job=job),202
