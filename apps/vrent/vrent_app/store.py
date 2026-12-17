"""Vrent persistence layer.

Azure mode: Cosmos DB is authoritative for vault, sales, campaigns, sends and audit.
Local/demo mode: SQLite is retained for developer testing only.
"""
import os
import sqlite3
import threading
import json
import uuid
from pathlib import Path
from . import integrations

LOCK = threading.RLock()
DB = os.getenv("VRENT_DB_PATH", "./instance/vrent.db")
Path(DB).parent.mkdir(parents=True, exist_ok=True)


def _azure_mode():
    return os.getenv("VR_MODE", "dev").lower() == "azure"


def _container(name):
    """Return a configured Cosmos container by its existing Vrent container name."""
    from azure.cosmos import CosmosClient
    endpoint = os.environ["COSMOS_ENDPOINT"]
    key = os.getenv("COSMOS_KEY")
    if not key:
        raise RuntimeError("COSMOS_KEY is not configured")
    client = CosmosClient(endpoint, credential=key)
    db = client.get_database_client(os.getenv("COSMOS_DATABASE", "vrent"))
    return db.get_container_client(name)


def _customers_container(): return _container(os.getenv("COSMOS_CUSTOMERS_CONTAINER", "customers"))
def _sales_container(): return _container(os.getenv("COSMOS_SALES_CONTAINER", "sales"))
def _campaigns_container(): return _container(os.getenv("COSMOS_CAMPAIGNS_CONTAINER", "campaigns"))
def _sends_container(): return _container(os.getenv("COSMOS_SENDS_CONTAINER", "sends"))
def _audit_container(): return _container(os.getenv("COSMOS_AUDIT_CONTAINER", "audit"))


def _query_all(container, query="SELECT * FROM c", parameters=None, limit=1000):
    rows = container.query_items(query=query, parameters=parameters or [], enable_cross_partition_query=True)
    return list(rows)[:limit]


def conn():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    c.execute("""CREATE TABLE IF NOT EXISTS vault(
      token TEXT PRIMARY KEY,vendor_id TEXT NOT NULL,fingerprint TEXT NOT NULL,
      ciphertext TEXT NOT NULL,nonce TEXT NOT NULL,wrapped_dek TEXT NOT NULL,
      dek_nonce TEXT DEFAULT '',key_id TEXT DEFAULT '',encryption_algorithm TEXT DEFAULT 'AES-256-GCM',
      consent INTEGER DEFAULT 0,created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    c.execute("""CREATE TABLE IF NOT EXISTS customers(
      id INTEGER PRIMARY KEY AUTOINCREMENT,vendor_id TEXT,email TEXT,display_name TEXT,
      token TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    c.execute("""CREATE TABLE IF NOT EXISTS sales(
      id INTEGER PRIMARY KEY AUTOINCREMENT,token TEXT,vendor_id TEXT,store TEXT,product TEXT,
      qty INTEGER,unit_price REAL,total REAL,created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    c.execute("""CREATE TABLE IF NOT EXISTS campaigns(
      id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT,basis TEXT,rule TEXT,threshold REAL,
      offer TEXT,channel TEXT,status TEXT,sent_count INTEGER DEFAULT 0,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    c.execute("""CREATE TABLE IF NOT EXISTS sends(
      campaign_id INTEGER,token TEXT,status TEXT,destination_masked TEXT,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(campaign_id,token))""")
    c.execute("""CREATE TABLE IF NOT EXISTS audit(
      id INTEGER PRIMARY KEY AUTOINCREMENT,actor TEXT,action TEXT,token TEXT,details TEXT,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    cols = {r[1] for r in c.execute("PRAGMA table_info(vault)").fetchall()}
    for name, decl in (("dek_nonce", "TEXT DEFAULT ''"), ("key_id", "TEXT DEFAULT ''"), ("encryption_algorithm", "TEXT DEFAULT 'AES-256-GCM'")):
        if name not in cols: c.execute(f"ALTER TABLE vault ADD COLUMN {name} {decl}")
    c.commit()
    return c


def audit(actor, action, token=None, details=None):
    details = details or {}
    if _azure_mode():
        actor = str(actor or "system")
        doc = {"id": str(uuid.uuid4()), "actor": actor, "action": action,
               "token": token, "details": details,
               "created_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat()}
        _audit_container().upsert_item(doc)
        return doc["id"]
    with LOCK, conn() as c:
        c.execute("INSERT INTO audit(actor,action,token,details) VALUES(?,?,?,?)",
                  (actor, action, token, json.dumps(details)))
        c.commit()


def get_vendor_by_identity(tenant_id, oid):
    return integrations.get_vendor_by_identity(tenant_id, oid) if _azure_mode() else None


def save_vault(record):
    if _azure_mode():
        integrations.persist_vault(record)
    else:
        with LOCK, conn() as c:
            c.execute("""INSERT INTO vault(token,vendor_id,fingerprint,ciphertext,nonce,wrapped_dek,dek_nonce,key_id,encryption_algorithm,consent)
            VALUES(?,?,?,?,?,?,?,?,?,?)""", (record["token"], record["vendor_id"], record["fingerprint"], record["ciphertext"],
            record["nonce"], record["wrapped_dek"], record.get("dek_nonce", ""), record.get("key_id", ""),
            record.get("encryption_algorithm", "AES-256-GCM"), int(record.get("consent", False))))
            c.commit()
    audit(record["vendor_id"], "token_created", record["token"])


def get_vault(token, vendor_id=None):
    if _azure_mode():
        if not vendor_id: return None
        cache_key = "vault:" + vendor_id + ":" + token
        cached = integrations.cache_get(cache_key)
        if cached: return cached
        record = integrations.get_vault_cosmos(token, vendor_id)
        if record: integrations.cache_set(cache_key, record)
        return record
    with LOCK, conn() as c:
        row = c.execute("SELECT * FROM vault WHERE token=?", (token,)).fetchone()
        return dict(row) if row else None


def find_fingerprint(vendor, fingerprint):
    if _azure_mode(): return integrations.find_fingerprint_cosmos(vendor, fingerprint)
    with LOCK, conn() as c:
        row = c.execute("SELECT * FROM vault WHERE vendor_id=? AND fingerprint=?", (vendor, fingerprint)).fetchone()
        return dict(row) if row else None


def all_vault():
    if _azure_mode(): return integrations.list_vault_cosmos()
    with LOCK, conn() as c: return [dict(row) for row in c.execute("SELECT * FROM vault ORDER BY created_at DESC")]


def set_consent(token, yes, vendor_id=None):
    if _azure_mode():
        if not vendor_id: raise ValueError("vendor_id is required to update consent")
        record = integrations.get_vault_cosmos(token, vendor_id)
        if not record: raise ValueError("Vault record not found")
        record["consent"] = bool(yes)
        integrations.persist_vault(record)
        integrations.cache_set("vault:" + vendor_id + ":" + token, record)
    else:
        with LOCK, conn() as c:
            c.execute("UPDATE vault SET consent=? WHERE token=?", (int(yes), token)); c.commit()
    audit("employee", "consent_updated", token, {"consent": bool(yes)})


def add_customer(vendor, email, name, token):
    """Persist vendor-owned customer contact details in Cosmos in Azure mode."""
    if _azure_mode():
        doc = {
            "id": str(uuid.uuid4()),
            "vendor_id": str(vendor),
            "email": str(email or ""),
            "display_name": str(name or ""),
            "token": str(token),
            "created_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        }
        _customers_container().upsert_item(doc)
        audit(vendor, "customer_created", token, {"customer_id": doc["id"]})
        return doc["id"]
    with LOCK, conn() as c:
        cur = c.execute(
            "INSERT INTO customers(vendor_id,email,display_name,token) VALUES(?,?,?,?)",
            (vendor, email or "", name or "", token),
        )
        c.commit()
        return cur.lastrowid


def add_sale(record):
    if _azure_mode():
        doc = {"id": str(uuid.uuid4()), "token": record["token"], "vendor_id": record["vendor_id"],
               "store": record.get("store", "Vendor"), "product": record.get("product", "Item"),
               "qty": int(record["qty"]), "unit_price": float(record["unit_price"]),
               "total": float(record["total"]),
               "created_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat()}
        _sales_container().upsert_item(doc)
        audit(record["vendor_id"], "sale_created", record["token"], {"sale_id": doc["id"], "total": doc["total"]})
        return doc["id"]
    with LOCK, conn() as c:
        cur = c.execute("INSERT INTO sales(token,vendor_id,store,product,qty,unit_price,total) VALUES(?,?,?,?,?,?,?)",
            (record["token"], record["vendor_id"], record["store"], record["product"], record["qty"], record["unit_price"], record["total"]))
        c.commit(); return cur.lastrowid


def sales(vendor_id=None):
    if _azure_mode():
        if vendor_id:
            return _query_all(_sales_container(), "SELECT * FROM c WHERE c.vendor_id=@v ORDER BY c.created_at DESC",
                              [{"name": "@v", "value": vendor_id}])
        return _query_all(_sales_container(), "SELECT * FROM c ORDER BY c.created_at DESC")
    with LOCK, conn() as c: return [dict(row) for row in c.execute("SELECT * FROM sales ORDER BY id DESC LIMIT 500")]


def dashboard():
    if _azure_mode():
        vault = all_vault(); sale_rows = sales(); campaign_rows = campaigns()
        return {"tokens": len(vault), "consented": sum(1 for r in vault if r.get("consent")),
                "sales": len(sale_rows), "revenue": sum(float(r.get("total", 0)) for r in sale_rows),
                "campaigns": len(campaign_rows)}
    with LOCK, conn() as c:
        return {"tokens": c.execute("SELECT COUNT(*) FROM vault").fetchone()[0],
                "consented": c.execute("SELECT COUNT(*) FROM vault WHERE consent=1").fetchone()[0],
                "sales": c.execute("SELECT COUNT(*) FROM sales").fetchone()[0],
                "revenue": c.execute("SELECT COALESCE(SUM(total),0) FROM sales").fetchone()[0],
                "campaigns": c.execute("SELECT COUNT(*) FROM campaigns").fetchone()[0]}


def eligible(basis, rule, threshold):
    sale_rows = sales()
    totals = {}
    for row in sale_rows:
        token = row.get("token")
        if not token: continue
        item = totals.setdefault(token, {"total": 0.0, "maxbill": 0.0})
        amount = float(row.get("total", 0))
        item["total"] += amount
        item["maxbill"] = max(item["maxbill"], amount)
    consent_by_token = {r.get("token"): bool(r.get("consent")) for r in all_vault()} if _azure_mode() else None
    if not _azure_mode():
        with LOCK, conn() as c:
            consent_by_token = {r["token"]: bool(r["consent"]) for r in c.execute("SELECT token,consent FROM vault").fetchall()}
    out = []
    for token, values in totals.items():
        amount = values["maxbill"] if basis == "single" else values["total"]
        ok = amount == threshold if rule == "eq" else amount >= threshold if rule == "ge" else amount > threshold
        if ok and consent_by_token.get(token, False): out.append({"token": token, "spend": values["total"], "basis_amount": amount})
    return out


def create_campaign(record):
    if _azure_mode():
        cid = str(uuid.uuid4())
        doc = {"id": cid, "name": record["name"], "basis": record["basis"], "rule": record["rule"],
               "threshold": float(record["threshold"]), "offer": record["offer"], "channel": record["channel"],
               "status": "processing", "sent_count": 0,
               "created_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat()}
        _campaigns_container().upsert_item(doc)
        return cid
    with LOCK, conn() as c:
        cur = c.execute("INSERT INTO campaigns(name,basis,rule,threshold,offer,channel,status) VALUES(?,?,?,?,?,?,?)",
            (record["name"], record["basis"], record["rule"], record["threshold"], record["offer"], record["channel"], "processing"))
        c.commit(); return cur.lastrowid


def add_send(campaign_id, token, status="mock_sent"):
    if _azure_mode():
        # Tokens are globally unique. Query by token across the vault container
        # instead of loading every vault record into application memory.
        vault_container = _container(os.getenv("COSMOS_CONTAINER", "token-vault"))
        matches = vault_container.query_items(
            query="SELECT TOP 1 c.vendor_id FROM c WHERE c.token = @token",
            parameters=[{"name": "@token", "value": token}],
            enable_cross_partition_query=True,
        )
        vault_record = next(iter(matches), None)
        if not vault_record or not vault_record.get("vendor_id"):
            raise ValueError("Vault record not found for campaign send")
        vendor_id = vault_record["vendor_id"]
        doc = {"id": str(uuid.uuid4()), "campaign_id": str(campaign_id), "vendor_id": vendor_id,
               "token": token, "status": status, "destination_masked": "",
               "created_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat()}
        try: _sends_container().create_item(doc); return True
        except Exception as exc:
            if getattr(exc, "status_code", None) == 409: return False
            raise
    with LOCK, conn() as c:
        try: c.execute("INSERT INTO sends(campaign_id,token,status) VALUES(?,?,?)", (campaign_id, token, status)); c.commit(); return True
        except sqlite3.IntegrityError: return False


def finish_campaign(campaign_id, count):
    if _azure_mode():
        container = _campaigns_container()
        doc = container.read_item(item=str(campaign_id), partition_key=str(campaign_id))
        doc["status"] = "completed"; doc["sent_count"] = int(count)
        container.replace_item(item=str(campaign_id), body=doc)
        return
    with LOCK, conn() as c: c.execute("UPDATE campaigns SET status='completed',sent_count=? WHERE id=?", (count, campaign_id)); c.commit()


def campaigns():
    if _azure_mode(): return _query_all(_campaigns_container(), "SELECT * FROM c ORDER BY c.created_at DESC")
    with LOCK, conn() as c: return [dict(row) for row in c.execute("SELECT * FROM campaigns ORDER BY id DESC")]


def send_history():
    if _azure_mode():
        sends = _query_all(_sends_container(), "SELECT * FROM c ORDER BY c.created_at DESC", limit=500)
        names = {str(c["id"]): c.get("name", "") for c in campaigns()}
        for row in sends: row["name"] = names.get(str(row.get("campaign_id")), "")
        return sends[:200]
    with LOCK, conn() as c: return [dict(row) for row in c.execute("SELECT sends.*,campaigns.name FROM sends JOIN campaigns ON sends.campaign_id=campaigns.id ORDER BY sends.created_at DESC LIMIT 200")]


def audit_rows():
    if _azure_mode(): return _query_all(_audit_container(), "SELECT * FROM c ORDER BY c.created_at DESC", limit=200)
    with LOCK, conn() as c: return [dict(row) for row in c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200")]
