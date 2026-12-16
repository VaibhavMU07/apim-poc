import os, sqlite3, threading, json
from pathlib import Path
LOCK=threading.RLock()
DB=os.getenv("VRENT_DB_PATH","./instance/vrent.db")
Path(DB).parent.mkdir(parents=True, exist_ok=True)

def conn():
    c=sqlite3.connect(DB); c.row_factory=sqlite3.Row
    c.execute("""CREATE TABLE IF NOT EXISTS vault(
      token TEXT PRIMARY KEY,vendor_id TEXT NOT NULL,fingerprint TEXT NOT NULL,
      ciphertext TEXT NOT NULL,nonce TEXT NOT NULL,wrapped_dek TEXT NOT NULL,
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
    c.commit(); return c

def audit(actor,action,token=None,details=None):
    with LOCK,conn() as c:
        c.execute("INSERT INTO audit(actor,action,token,details) VALUES(?,?,?,?)",
                  (actor,action,token,json.dumps(details or {}))); c.commit()

def save_vault(r):
    with LOCK,conn() as c:
        c.execute("""INSERT INTO vault(token,vendor_id,fingerprint,ciphertext,nonce,wrapped_dek,consent)
        VALUES(?,?,?,?,?,?,?)""",(r["token"],r["vendor_id"],r["fingerprint"],r["ciphertext"],
        r["nonce"],r["wrapped_dek"],int(r.get("consent",False)))); c.commit()
    audit(r["vendor_id"],"token_created",r["token"])
def get_vault(token):
    with LOCK,conn() as c:
        x=c.execute("SELECT * FROM vault WHERE token=?",(token,)).fetchone()
        return dict(x) if x else None
def find_fingerprint(vendor,fp):
    with LOCK,conn() as c:
        x=c.execute("SELECT * FROM vault WHERE vendor_id=? AND fingerprint=?",(vendor,fp)).fetchone()
        return dict(x) if x else None
def all_vault():
    with LOCK,conn() as c: return [dict(x) for x in c.execute("SELECT * FROM vault ORDER BY created_at DESC")]
def set_consent(token,yes):
    with LOCK,conn() as c: c.execute("UPDATE vault SET consent=? WHERE token=?",(int(yes),token)); c.commit()
    audit("employee","consent_updated",token,{"consent":bool(yes)})
def add_customer(vendor,email,name,token):
    with LOCK,conn() as c:
        c.execute("INSERT INTO customers(vendor_id,email,display_name,token) VALUES(?,?,?,?)",(vendor,email,name,token));c.commit()
def add_sale(r):
    with LOCK,conn() as c:
        cur=c.execute("INSERT INTO sales(token,vendor_id,store,product,qty,unit_price,total) VALUES(?,?,?,?,?,?,?)",
        (r["token"],r["vendor_id"],r["store"],r["product"],r["qty"],r["unit_price"],r["total"]))
        c.commit(); return cur.lastrowid
def sales():
    with LOCK,conn() as c:return [dict(x) for x in c.execute("SELECT * FROM sales ORDER BY id DESC LIMIT 500")]
def dashboard():
    with LOCK,conn() as c:
        return {"tokens":c.execute("SELECT COUNT(*) FROM vault").fetchone()[0],
        "consented":c.execute("SELECT COUNT(*) FROM vault WHERE consent=1").fetchone()[0],
        "sales":c.execute("SELECT COUNT(*) FROM sales").fetchone()[0],
        "revenue":c.execute("SELECT COALESCE(SUM(total),0) FROM sales").fetchone()[0],
        "campaigns":c.execute("SELECT COUNT(*) FROM campaigns").fetchone()[0]}
def eligible(basis,rule,threshold):
    with LOCK,conn() as c:
        rows=c.execute("""SELECT v.token,v.consent,SUM(s.total) total,MAX(s.total) maxbill
        FROM sales s JOIN vault v ON s.token=v.token GROUP BY v.token,v.consent""").fetchall()
    out=[]
    for x in rows:
        amount=x["maxbill"] if basis=="single" else x["total"]
        ok=amount==threshold if rule=="eq" else amount>=threshold if rule=="ge" else amount>threshold
        if ok and x["consent"]:out.append({"token":x["token"],"spend":x["total"],"basis_amount":amount})
    return out
def create_campaign(r):
    with LOCK,conn() as c:
        cur=c.execute("INSERT INTO campaigns(name,basis,rule,threshold,offer,channel,status) VALUES(?,?,?,?,?,?,?)",
        (r["name"],r["basis"],r["rule"],r["threshold"],r["offer"],r["channel"],"processing"))
        c.commit();return cur.lastrowid
def add_send(cid,token,status="mock_sent"):
    with LOCK,conn() as c:
        try:c.execute("INSERT INTO sends(campaign_id,token,status) VALUES(?,?,?)",(cid,token,status));c.commit();return True
        except sqlite3.IntegrityError:return False
def finish_campaign(cid,count):
    with LOCK,conn() as c:c.execute("UPDATE campaigns SET status='completed',sent_count=? WHERE id=?",(count,cid));c.commit()
def campaigns():
    with LOCK,conn() as c:return [dict(x) for x in c.execute("SELECT * FROM campaigns ORDER BY id DESC")]
def send_history():
    with LOCK,conn() as c:return [dict(x) for x in c.execute("SELECT sends.*,campaigns.name FROM sends JOIN campaigns ON sends.campaign_id=campaigns.id ORDER BY sends.created_at DESC LIMIT 200")]
def audit_rows():
    with LOCK,conn() as c:return [dict(x) for x in c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200")]
