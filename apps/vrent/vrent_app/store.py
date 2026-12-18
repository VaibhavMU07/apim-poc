"""Vrent Cosmos DB persistence layer.

Production persistence is Cosmos DB only. This module intentionally contains
no SQLite import, database file, or local persistence fallback.
"""
import os
import uuid
from datetime import datetime, timezone
from functools import lru_cache

from azure.cosmos import CosmosClient, exceptions


def _now():
    return datetime.now(timezone.utc).isoformat()


@lru_cache(maxsize=1)
def _database():
    endpoint = os.getenv("COSMOS_ENDPOINT", "").strip()
    key = os.getenv("COSMOS_KEY", "").strip()
    if not endpoint or not key:
        raise RuntimeError("COSMOS_ENDPOINT and COSMOS_KEY must be configured.")
    client = CosmosClient(endpoint, credential=key)
    return client.get_database_client(os.getenv("COSMOS_DATABASE", "vrent"))


@lru_cache(maxsize=16)
def _container(container_name):
    return _database().get_container_client(container_name)


def _vault():
    return _container(os.getenv("COSMOS_CONTAINER", "token-vault"))


def _vendors():
    return _container(os.getenv("COSMOS_VENDOR_CONTAINER", "vendors"))


def _customers():
    return _container(os.getenv("COSMOS_CUSTOMERS_CONTAINER", "customers"))


def _sales():
    return _container(os.getenv("COSMOS_SALES_CONTAINER", "sales"))


def _campaigns():
    return _container(os.getenv("COSMOS_CAMPAIGNS_CONTAINER", "campaigns"))


def _sends():
    return _container(os.getenv("COSMOS_SENDS_CONTAINER", "sends"))


def _audit():
    return _container(os.getenv("COSMOS_AUDIT_CONTAINER", "audit"))


def _query(container, query="SELECT * FROM c", parameters=None, limit=1000):
    items = container.query_items(
        query=query,
        parameters=parameters or [],
        enable_cross_partition_query=True,
    )
    result = []
    for item in items:
        result.append(dict(item))
        if len(result) >= limit:
            break
    return result


def _new_id():
    return str(uuid.uuid4())


# ------------------------------ Audit -------------------------------------

def audit(actor, action, token=None, details=None):
    actor = str(actor or "system")
    document = {
        "id": _new_id(),
        "actor": actor,
        "action": str(action),
        "token": token,
        "details": details or {},
        "created_at": _now(),
    }
    _audit().create_item(body=document)
    return document["id"]


def audit_rows():
    return _query(
        _audit(),
        "SELECT * FROM c ORDER BY c.created_at DESC",
        limit=500,
    )


# ------------------------------- Vault -----------------------------------

def save_vault(record):
    document = dict(record)
    document["id"] = str(document.get("id") or document["token"])
    if not document.get("vendor_id"):
        raise ValueError("vendor_id is required for vault records.")
    _vault().upsert_item(body=document)
    audit(document["vendor_id"], "token_created", document.get("token"))
    return document


def get_vault(token, vendor_id):
    if not token or not vendor_id:
        return None
    rows = _query(
        _vault(),
        "SELECT TOP 1 * FROM c WHERE c.token = @token AND c.vendor_id = @vendor",
        [
            {"name": "@token", "value": str(token)},
            {"name": "@vendor", "value": str(vendor_id)},
        ],
        limit=1,
    )
    return rows[0] if rows else None


def get_vault_by_token(token):
    if not token:
        return None
    rows = _query(
        _vault(),
        "SELECT TOP 1 * FROM c WHERE c.token = @token",
        [{"name": "@token", "value": str(token)}],
        limit=1,
    )
    return rows[0] if rows else None


def find_fingerprint(vendor_id, fingerprint):
    rows = _query(
        _vault(),
        "SELECT TOP 1 * FROM c WHERE c.vendor_id = @vendor AND c.fingerprint = @fp",
        [
            {"name": "@vendor", "value": str(vendor_id)},
            {"name": "@fp", "value": str(fingerprint)},
        ],
        limit=1,
    )
    return rows[0] if rows else None


def all_vault():
    return _query(_vault(), "SELECT * FROM c ORDER BY c.created_at DESC", limit=5000)


def set_consent(token, enabled, vendor_id, actor="employee"):
    record = get_vault(token, vendor_id)
    if not record:
        return False
    record["consent"] = bool(enabled)
    record["consent_updated_at"] = _now()
    record["consent_updated_by"] = str(actor)
    _vault().replace_item(item=record["id"], body=record)
    audit(actor, "consent_updated", token, {
        "vendor_id": vendor_id, "consent": bool(enabled)
    })
    return True


# ----------------------------- Customers ---------------------------------

def add_customer(vendor_id, email, display_name, token):
    """Store encrypted customer profile in Cosmos DB."""
    from . import crypto

    profile = {
        "token": str(token),
        "email": str(email or "").strip(),
        "display_name": str(display_name or "").strip(),
    }

    encrypted = crypto.encrypt_profile(profile)

    document = {
        "id": _new_id(),
        "vendor_id": str(vendor_id),
        "token": str(token),
        **encrypted,
        "created_at": _now(),
    }

    _customers().create_item(body=document)
    audit(vendor_id, "customer_profile_saved", token)

    return document["id"]








# ------------------------------- Sales -----------------------------------

def add_sale(record):
    document = dict(record)
    document["id"] = _new_id()
    document["created_at"] = _now()
    if not document.get("vendor_id"):
        raise ValueError("vendor_id is required for sales records.")
    _sales().create_item(body=document)
    audit(document["vendor_id"], "sale_recorded", document.get("token"),
          {"sale_id": document["id"], "total": document.get("total", 0)})
    return document["id"]


def sales():
    return _query(_sales(), "SELECT * FROM c ORDER BY c.created_at DESC", limit=5000)


# ----------------------------- Campaigns ---------------------------------

def create_campaign(record):
    campaign_id = _new_id()
    document = {
        "id": campaign_id,
        "name": str(record.get("name", "Campaign")),
        "basis": str(record.get("basis", "single")),
        "rule": str(record.get("rule", "ge")),
        "threshold": float(record.get("threshold", 0)),
        "offer": str(record.get("offer", "10%")),
        "channel": str(record.get("channel", "mock")),
        "status": "processing",
        "sent_count": 0,
        "created_at": _now(),
    }
    _campaigns().create_item(body=document)
    return campaign_id


def campaigns():
    return _query(
        _campaigns(),
        "SELECT * FROM c ORDER BY c.created_at DESC",
        limit=1000,
    )


def eligible(basis, rule, threshold):
    """Return tokens meeting the spend rule and with recorded consent."""
    spend_by_token = {}
    for sale in sales():
        token = sale.get("token")
        if not token:
            continue
        amount = float(sale.get("total", 0) or 0)
        totals = spend_by_token.setdefault(token, {"total": 0.0, "maxbill": 0.0})
        totals["total"] += amount
        totals["maxbill"] = max(totals["maxbill"], amount)

    consented = {
        row.get("token")
        for row in all_vault()
        if row.get("consent") is True or row.get("consent") == 1
    }
    output = []
    threshold = float(threshold)
    for token, amounts in spend_by_token.items():
        value = amounts["maxbill"] if basis == "single" else amounts["total"]
        matches = (
            value == threshold if rule == "eq"
            else value >= threshold if rule == "ge"
            else value > threshold
        )
        if matches and token in consented:
            output.append({
                "token": token,
                "spend": amounts["total"],
                "basis_amount": value,
            })
    return output



def campaign_candidates(basis, rule, threshold):
    """Return purchase-linked tokens with consent and rule eligibility."""
    spend_by_token = {}
    for sale in sales():
        token = sale.get("token")
        if not token:
            continue
        amount = float(sale.get("total", 0) or 0)
        totals = spend_by_token.setdefault(token, {"total": 0.0, "maxbill": 0.0})
        totals["total"] += amount
        totals["maxbill"] = max(totals["maxbill"], amount)

    vault_by_token = {
        row.get("token"): row
        for row in all_vault()
        if row.get("token")
    }
    threshold = float(threshold)
    output = []
    for token, amounts in spend_by_token.items():
        record = vault_by_token.get(token)
        if not record:
            continue
        value = amounts["maxbill"] if basis == "single" else amounts["total"]
        matches = (
            value == threshold if rule == "eq"
            else value >= threshold if rule == "ge"
            else value > threshold
        )
        consent = record.get("consent") is True or record.get("consent") == 1
        output.append({
            "token": token,
            "vendor_id": record.get("vendor_id", ""),
            "spend": amounts["total"],
            "basis_amount": value,
            "consent": consent,
            "eligible": bool(matches and consent),
        })
    return sorted(output, key=lambda row: row["token"])

def add_send(campaign_id, token, status="mock_sent"):
    vault_record = get_vault_by_token(token)
    if not vault_record:
        raise ValueError("Vault record not found for campaign send.")
    if not (vault_record.get("consent") is True or vault_record.get("consent") == 1):
        raise ValueError("Customer consent is not active; campaign send blocked.")

    vendor_id = vault_record["vendor_id"]
    existing = _query(
        _sends(),
        "SELECT TOP 1 c.id FROM c WHERE c.campaign_id = @campaign AND c.token = @token",
        [
            {"name": "@campaign", "value": str(campaign_id)},
            {"name": "@token", "value": str(token)},
        ],
        limit=1,
    )
    if existing:
        return False

    document = {
        "id": _new_id(),
        "campaign_id": str(campaign_id),
        "vendor_id": vendor_id,
        "token": str(token),
        "status": str(status),
        "destination_masked": "",
        "created_at": _now(),
    }
    try:
        _sends().create_item(body=document)
        return True
    except exceptions.CosmosResourceExistsError:
        return False


def finish_campaign(campaign_id, count):
    container = _campaigns()
    document = container.read_item(item=str(campaign_id), partition_key=str(campaign_id))
    document["status"] = "completed"
    document["sent_count"] = int(count)
    document["completed_at"] = _now()
    container.replace_item(item=document["id"], body=document)


def send_history():
    rows = _query(
        _sends(),
        "SELECT * FROM c ORDER BY c.created_at DESC",
        limit=1000,
    )
    campaign_names = {str(row["id"]): row.get("name", "") for row in campaigns()}
    for row in rows:
        row["name"] = campaign_names.get(str(row.get("campaign_id")), "")
    return rows


# --------------------------- Vendor identity -----------------------------

def get_vendor_by_identity(tenant_id, object_id):
    rows = _query(
        _vendors(),
        "SELECT TOP 1 * FROM c WHERE c.tenant_id = @tenant AND c.oid = @oid",
        [
            {"name": "@tenant", "value": str(tenant_id)},
            {"name": "@oid", "value": str(object_id)},
        ],
        limit=1,
    )
    return rows[0] if rows else None


# ----------------------------- Dashboard ---------------------------------

def dashboard():
    vault_rows = all_vault()
    sale_rows = sales()
    campaign_rows = campaigns()
    return {
        "tokens": len(vault_rows),
        "consented": sum(
            1 for row in vault_rows
            if row.get("consent") is True or row.get("consent") == 1
        ),
        "sales": len(sale_rows),
        "revenue": sum(float(row.get("total", 0) or 0) for row in sale_rows),
        "campaigns": len(campaign_rows),
    }
