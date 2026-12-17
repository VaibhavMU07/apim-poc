
import os
import sqlite3
import threading
import json
from . import integrations
from pathlib import Path

LOCK = threading.RLock()
DB = os.getenv("VRENT_DB_PATH", "./instance/vrent.db")
Path(DB).parent.mkdir(parents=True, exist_ok=True)


def conn():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row

    c.execute("""CREATE TABLE IF NOT EXISTS vault(
      token TEXT PRIMARY KEY,
      vendor_id TEXT NOT NULL,
      fingerprint TEXT NOT NULL,
      ciphertext TEXT NOT NULL,
      nonce TEXT NOT NULL,
      wrapped_dek TEXT NOT NULL,
      dek_nonce TEXT DEFAULT '',
      key_id TEXT DEFAULT '',
      encryption_algorithm TEXT DEFAULT 'AES-256-GCM',
      consent INTEGER DEFAULT 0,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS customers(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      vendor_id TEXT,
      email TEXT,
      display_name TEXT,
      token TEXT,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS sales(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      token TEXT,
      vendor_id TEXT,
      store TEXT,
      product TEXT,
      qty INTEGER,
      unit_price REAL,
      total REAL,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS campaigns(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT,
      basis TEXT,
      rule TEXT,
      threshold REAL,
      offer TEXT,
      channel TEXT,
      status TEXT,
      sent_count INTEGER DEFAULT 0,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS sends(
      campaign_id INTEGER,
      token TEXT,
      status TEXT,
      destination_masked TEXT,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY(campaign_id, token)
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS audit(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      actor TEXT,
      action TEXT,
      token TEXT,
      details TEXT,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )""")

    # Upgrade older local lab databases without deleting existing records.
    cols = {
        r[1] for r in
        c.execute("PRAGMA table_info(vault)").fetchall()
    }

    for name, decl in (
        ("dek_nonce", "TEXT DEFAULT ''"),
        ("key_id", "TEXT DEFAULT ''"),
        ("encryption_algorithm", "TEXT DEFAULT 'AES-256-GCM'")
    ):
        if name not in cols:
            c.execute(f"ALTER TABLE vault ADD COLUMN {name} {decl}")

    c.commit()
    return c


def _azure_mode():
    return os.getenv("VR_MODE", "dev").lower() == "azure"


# Vendor identity lookup using Entra tenant ID and guest Object ID.
def get_vendor_by_identity(tenant_id, oid):
    if not _azure_mode():
        return None

    return integrations.get_vendor_by_identity(tenant_id, oid)


def audit(actor, action, token=None, details=None):
    with LOCK, conn() as c:
        c.execute(
            "INSERT INTO audit(actor,action,token,details) VALUES(?,?,?,?)",
            (actor, action, token, json.dumps(details or {}))
        )
        c.commit()


def save_vault(r):
    # Cosmos DB is authoritative in Azure mode.
    # SQLite is used only for local/demo mode.
    if _azure_mode():
        integrations.persist_vault(r)
    else:
        with LOCK, conn() as c:
            c.execute("""INSERT INTO vault(
                token,vendor_id,fingerprint,ciphertext,nonce,
                wrapped_dek,dek_nonce,key_id,encryption_algorithm,consent
            ) VALUES(?,?,?,?,?,?,?,?,?,?)""", (
                r["token"],
                r["vendor_id"],
                r["fingerprint"],
                r["ciphertext"],
                r["nonce"],
                r["wrapped_dek"],
                r.get("dek_nonce", ""),
                r.get("key_id", ""),
                r.get("encryption_algorithm", "AES-256-GCM"),
                int(r.get("consent", False))
            ))
            c.commit()

    audit(r["vendor_id"], "token_created", r["token"])


def get_vault(token, vendor_id=None):
    if _azure_mode():
        if not vendor_id:
            return None

        cached = integrations.cache_get(
            "vault:" + vendor_id + ":" + token
        )

        if cached:
            return cached

        rec = integrations.get_vault_cosmos(token, vendor_id)

        if rec:
            integrations.cache_set(
                "vault:" + vendor_id + ":" + token, rec
            )

        return rec

    with LOCK, conn() as c:
        x = c.execute(
            "SELECT * FROM vault WHERE token=? AND vendor_id=?",
            (token, vendor_id)
        ).fetchone()

        return dict(x) if x else None


def find_fingerprint(vendor, fp):
    if _azure_mode():
        return integrations.find_fingerprint_cosmos(vendor, fp)

    with LOCK, conn() as c:
        x = c.execute(
            "SELECT * FROM vault WHERE vendor_id=? AND fingerprint=?",
            (vendor, fp)
        ).fetchone()

        return dict(x) if x else None


def all_vault():
    if _azure_mode():
        return integrations.list_vault_cosmos()

    with LOCK, conn() as c:
        return [
            dict(x) for x in
            c.execute("SELECT * FROM vault ORDER BY created_at DESC")
        ]


def set_consent(token, yes, vendor_id=None):
    if _azure_mode():
        rec = integrations.get_vault_cosmos(token, vendor_id) if vendor_id else None

        if not rec:
            raise ValueError("Vault record not found")

        rec["consent"] = bool(yes)
        integrations.persist_vault(rec)

        integrations.cache_set(
            "vault:" + vendor_id + ":" + token, rec
        )
    else:
        with LOCK, conn() as c:
            c.execute(
                "UPDATE vault SET consent=? WHERE token=?",
                (int(yes), token)
            )
            c.commit()

    audit("employee", "consent_updated", token, {"consent": bool(yes)})


def add_customer(vendor, email, name, token):
    # Raw contact information is intentionally not retained.
    with LOCK, conn() as c:
        c.execute(
            "INSERT INTO customers(vendor_id,email,display_name,token) VALUES(?,?,?,?)",
            (vendor, "", "", token)
        )
        c.commit()


def add_sale(r):
    with LOCK, conn() as c:
        cur = c.execute(
            """INSERT INTO sales(
                token,vendor_id,store,product,qty,unit_price,total
            ) VALUES(?,?,?,?,?,?,?)""",
            (
                r["token"],
                r["vendor_id"],
                r["store"],
                r["product"],
                r["qty"],
                r["unit_price"],
                r["total"]
            )
        )

        c.commit()
        return cur.lastrowid


def sales(vendor_id=None):
    with LOCK, conn() as c:
        if vendor_id:
            rows = c.execute(
                "SELECT * FROM sales WHERE vendor_id=? ORDER BY id DESC LIMIT 500",
                (vendor_id,)
            )
        else:
            rows = c.execute(
                "SELECT * FROM sales ORDER BY id DESC LIMIT 500"
            )

        return [dict(x) for x in rows]


def dashboard():
    with LOCK, conn() as c:
        if _azure_mode():
            vault = all_vault()
            token_count = len(vault)
            consented = sum(
                1 for r in vault if r.get("consent")
            )
        else:
            token_count = c.execute(
                "SELECT COUNT(*) FROM vault"
            ).fetchone()[0]

            consented = c.execute(
                "SELECT COUNT(*) FROM vault WHERE consent=1"
            ).fetchone()[0]

        return {
            "tokens": token_count,
            "consented": consented,
            "sales": c.execute(
                "SELECT COUNT(*) FROM sales"
            ).fetchone()[0],
            "revenue": c.execute(
                "SELECT COALESCE(SUM(total),0) FROM sales"
            ).fetchone()[0],
            "campaigns": c.execute(
                "SELECT COUNT(*) FROM campaigns"
            ).fetchone()[0]
        }


def eligible(basis, rule, threshold):
    with LOCK, conn() as c:
        rows = c.execute(
            """SELECT token,SUM(total) total,MAX(total) maxbill
            FROM sales GROUP BY token"""
        ).fetchall()

    if _azure_mode():
        consent_by_token = {
            r.get("token"): bool(r.get("consent"))
            for r in all_vault()
        }
    else:
        with LOCK, conn() as c:
            consent_by_token = {
                r["token"]: bool(r["consent"])
                for r in c.execute(
                    "SELECT token,consent FROM vault"
                ).fetchall()
            }

    out = []

    for x in rows:
        amount = x["maxbill"] if basis == "single" else x["total"]

        ok = (
            amount == threshold if rule == "eq"
            else amount >= threshold if rule == "ge"
            else amount > threshold
        )

        if ok and consent_by_token.get(x["token"], False):
            out.append({
                "token": x["token"],
                "spend": x["total"],
                "basis_amount": amount
            })

    return out


def create_campaign(r):
    with LOCK, conn() as c:
        cur = c.execute(
            """INSERT INTO campaigns(
                name,basis,rule,threshold,offer,channel,status
            ) VALUES(?,?,?,?,?,?,?)""",
            (
                r["name"],
                r["basis"],
                r["rule"],
                r["threshold"],
                r["offer"],
                r["channel"],
                "processing"
            )
        )

        c.commit()
        return cur.lastrowid


def add_send(cid, token, status="mock_sent"):
    with LOCK, conn() as c:
        try:
            c.execute(
                "INSERT INTO sends(campaign_id,token,status) VALUES(?,?,?)",
                (cid, token, status)
            )
            c.commit()
            return True
        except sqlite3.IntegrityError:
            return False


def finish_campaign(cid, count):
    with LOCK, conn() as c:
        c.execute(
            "UPDATE campaigns SET status='completed',sent_count=? WHERE id=?",
            (count, cid)
        )
        c.commit()


def campaigns():
    with LOCK, conn() as c:
        return [
            dict(x) for x in
            c.execute("SELECT * FROM campaigns ORDER BY id DESC")
        ]


def send_history():
    with LOCK, conn() as c:
        return [
            dict(x) for x in
            c.execute("""SELECT sends.*,campaigns.name
            FROM sends JOIN campaigns
            ON sends.campaign_id=campaigns.id
            ORDER BY sends.created_at DESC LIMIT 200""")
        ]


def audit_rows():
    with LOCK, conn() as c:
        return [
            dict(x) for x in
            c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200")
        ]
