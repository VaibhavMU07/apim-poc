"""Vrent persistence layer. Cosmos DB is authoritative in Azure mode; SQLite is local-dev only."""
import os
import sqlite3
import threading
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from . import integrations

LOCK = threading.RLock()
DB = os.getenv("VRENT_DB_PATH", "./instance/vrent.db")


def _azure_mode():
    return os.getenv("VR_MODE", "dev").lower() == "azure"


def conn():
    Path(DB).parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    c.execute("""CREATE TABLE IF NOT EXISTS vault(
      token TEXT PRIMARY KEY,vendor_id TEXT NOT NULL,fingerprint TEXT NOT NULL,
      ciphertext TEXT NOT NULL,nonce TEXT NOT NULL,wrapped_dek TEXT NOT NULL,
      dek_nonce TEXT DEFAULT '',key_id TEXT DEFAULT '',encryption_algorithm TEXT DEFAULT 'AES-256-GCM',
      consent INTEGER DEFAULT 0,created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    c.execute("""CREATE TABLE IF NOT EXISTS sales(
      id TEXT PRIMARY KEY,token TEXT,vendor_id TEXT,store TEXT,product TEXT,
      qty INTEGER,unit_price REAL,total REAL,created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    c.execute("""CREATE TABLE IF NOT EXISTS campaigns(
      id TEXT PRIMARY KEY,name TEXT,basis TEXT,rule TEXT,threshold REAL,
      offer TEXT,channel TEXT,status TEXT,sent_count INTEGER DEFAULT 0,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    c.execute("""CREATE TABLE IF NOT EXISTS sends(
      id TEXT PRIMARY KEY,campaign_id TEXT,token TEXT,vendor_id TEXT,status TEXT,
      destination_masked TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    c.execute("""CREATE TABLE IF NOT EXISTS audit(
      id TEXT PRIMARY KEY,actor TEXT,action TEXT,token TEXT,details TEXT,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    c.commit()
    return c


def get_vendor_by_identity(tenant_id, oid):
    if not _azure_mode():
        return None
    return integrations.get_vendor_by_identity(tenant_id, oid)


def audit(actor, action, token=None, details=None):
    if _azure_mode():
        return integrations.audit_record({
            "id": str(uuid.uuid4()), "actor": str(actor), "action": action,
            "token": token, "details": details or {}, "created_at": datetime.now(timezone.utc).isoformat()
        })
    with LOCK, conn() as c:
        c.execute("INSERT INTO audit(id,actor,action,token,details) VALUES(?,?,?,?,?)",
                   (str(uuid.uuid4()), actor, action, token, json.dumps(details or {})))
        c.commit()


def save_vault(r):
    if _azure_mode():
        integrations.persist_vault(r)
    else:
        with LOCK, conn() as c:
            c.execute("""INSERT INTO vault(token,vendor_id,fingerprint,ciphertext,nonce,wrapped_dek,dek_nonce,key_id,encryption_algorithm,consent)
            VALUES(?,?,?,?,?,?,?,?,?,?)""", (r["token"], r["vendor_id"], r["fingerprint"], r["ciphertext"],
            r["nonce"], r["wrapped_dek"], r.get("dek_nonce", ""), r.get("key_id", ""),
            r.get("encryption_algorithm", "AES-256-GCM"), int(r.get("consent", False))))
            c.commit()
    audit(r["vendor_id"], "token_created", r["token"])


def get_vault(token, vendor_id=None):
    if not vendor_id:
        return None
    if _azure_mode():
        cached = integrations.cache_get("vault:" + vendor_id + ":" + token)
        if cached:
            return cached
        rec = integrations.get_vault_cosmos(token, vendor_id)
        if rec:
            integrations.cache_set("vault:" + vendor_id + ":" + token, rec)
        return rec
    with LOCK, conn() as c:
        x = c.execute("SELECT * FROM vault WHERE token=? AND vendor_id=?", (token, vendor_id)).fetchone()
        return dict(x) if x else None


def find_fingerprint(vendor, fp):
    if _azure_mode():
        return integrations.find_fingerprint_cosmos(vendor, fp)
    with LOCK, conn() as c:
        x = c.execute("SELECT * FROM vault WHERE vendor_id=? AND fingerprint=?", (vendor, fp)).fetchone()
        return dict(x) if x else None


def all_vault():
    if _azure_mode():
        return integrations.list_vault_cosmos()
    with LOCK, conn() as c:
        return [dict(x) for x in c.execute("SELECT * FROM vault ORDER BY created_at DESC")]


def set_consent(token, yes, vendor_id=None):
    rec = get_vault(token, vendor_id)
    if not rec:
        raise ValueError("Vault record not found")
    rec["consent"] = bool(yes)
    if _azure_mode():
        integrations.persist_vault(rec)
        integrations.cache_set("vault:" + vendor_id + ":" + token, rec)
    else:
        with LOCK, conn() as c:
            c.execute("UPDATE vault SET consent=? WHERE token=? AND vendor_id=?", (int(yes), token, vendor_id))
            c.commit()
    audit("employee", "consent_updated", token, {"consent": bool(yes)})


def add_customer(vendor, email, name, token):
    # Contact PII is deliberately not persisted by this POC function.
    return True


def add_sale(r):
    doc = dict(r)
    doc.setdefault("id", str(uuid.uuid4()))
    doc.setdefault("created_at", datetime.now(timezone.utc).isoformat())
    if _azure_mode():
        integrations.save_sale(doc)
        return doc["id"]
    with LOCK, conn() as c:
        c.execute("INSERT INTO sales(id,token,vendor_id,store,product,qty,unit_price,total) VALUES(?,?,?,?,?,?,?,?)",
                  (doc["id"], doc["token"], doc["vendor_id"], doc["store"], doc["product"], doc["qty"], doc["unit_price"], doc["total"]))
        c.commit()
    return doc["id"]


def sales(vendor_id=None):
    if _azure_mode():
        return integrations.list_sales(vendor_id=vendor_id)
    with LOCK, conn() as c:
        if vendor_id:
            rows = c.execute("SELECT * FROM sales WHERE vendor_id=? ORDER BY created_at DESC LIMIT 500", (vendor_id,))
        else:
            rows = c.execute("SELECT * FROM sales ORDER BY created_at DESC LIMIT 500")
        return [dict(x) for x in rows]


def dashboard():
    vault = all_vault()
    sale_rows = sales()
    campaign_rows = campaigns()
    return {"tokens": len(vault), "consented": sum(1 for r in vault if r.get("consent")),
            "sales": len(sale_rows), "revenue": sum(float(r.get("total", 0) or 0) for r in sale_rows),
            "campaigns": len(campaign_rows)}


def eligible(basis, rule, threshold):
    sale_rows = sales()
    totals = {}
    for row in sale_rows:
        token = row.get("token")
        if not token:
            continue
        entry = totals.setdefault(token, {"total": 0.0, "maxbill": 0.0})
        amount = float(row.get("total", 0) or 0)
        entry["total"] += amount
        entry["maxbill"] = max(entry["maxbill"], amount)
    consent_by_token = {r.get("token"): bool(r.get("consent")) for r in all_vault()}
    out = []
    for token, values in totals.items():
        amount = values["maxbill"] if basis == "single" else values["total"]
        ok = amount == threshold if rule == "eq" else amount >= threshold if rule == "ge" else amount > threshold
        if ok and consent_by_token.get(token, False):
            out.append({"token": token, "spend": values["total"], "basis_amount": amount})
    return out


def create_campaign(r):
    doc = dict(r)
    doc.update({"id": str(uuid.uuid4()), "status": "processing", "sent_count": 0, "created_at": datetime.now(timezone.utc).isoformat()})
    if _azure_mode():
        integrations.save_campaign(doc)
    else:
        with LOCK, conn() as c:
            c.execute("INSERT INTO campaigns(id,name,basis,rule,threshold,offer,channel,status,sent_count) VALUES(?,?,?,?,?,?,?,?,?)",
                      (doc["id"], doc["name"], doc["basis"], doc["rule"], doc["threshold"], doc["offer"], doc["channel"], doc["status"], 0))
            c.commit()
    return doc["id"]


def add_send(cid, token, status="mock_sent"):
    rec = next((r for r in all_vault() if r.get("token") == token), None)
    if not rec:
        return False
    doc = {"id": str(uuid.uuid4()), "campaign_id": str(cid), "token": token,
           "vendor_id": rec["vendor_id"], "status": status, "destination_masked": "", "created_at": datetime.now(timezone.utc).isoformat()}
    if _azure_mode():
        return integrations.add_send_record(doc)
    with LOCK, conn() as c:
        try:
            c.execute("INSERT INTO sends(id,campaign_id,token,vendor_id,status,destination_masked) VALUES(?,?,?,?,?,?)",
                      (doc["id"], doc["campaign_id"], token, doc["vendor_id"], status, ""))
            c.commit()
            return True
        except sqlite3.IntegrityError:
            return False


def finish_campaign(cid, count):
    if _azure_mode():
        doc = integrations.get_campaign(str(cid))
        if doc:
            doc.update({"status": "completed", "sent_count": int(count)})
            integrations.save_campaign(doc)
        return
    with LOCK, conn() as c:
        c.execute("UPDATE campaigns SET status='completed',sent_count=? WHERE id=?", (count, str(cid)))
        c.commit()


def campaigns():
    if _azure_mode():
        return integrations.list_campaigns()
    with LOCK, conn() as c:
        return [dict(x) for x in c.execute("SELECT * FROM campaigns ORDER BY created_at DESC")]


def send_history():
    if _azure_mode():
        sends = integrations.list_sends()
        names = {c["id"]: c.get("name", "") for c in campaigns()}
        for row in sends:
            row["name"] = names.get(row.get("campaign_id"), "")
        return sends
    with LOCK, conn() as c:
        return [dict(x) for x in c.execute("SELECT sends.*,campaigns.name FROM sends LEFT JOIN campaigns ON sends.campaign_id=campaigns.id ORDER BY sends.created_at DESC LIMIT 200")]


def audit_rows():
    if _azure_mode():
        return integrations.list_audit()
    with LOCK, conn() as c:
        return [dict(x) for x in c.execute("SELECT * FROM audit ORDER BY created_at DESC LIMIT 200")]
