
"""Vrent persistence layer.
Cosmos DB is the only persistence backend. No SQLite or local DB fallback.
"""

import os
import uuid
from datetime import datetime, timezone

from . import integrations, crypto


def _now():
    return datetime.now(timezone.utc).isoformat()


def _container(name_env, default_name):
    from azure.cosmos import CosmosClient

    endpoint = os.environ.get("COSMOS_ENDPOINT", "").strip()
    key = os.environ.get("COSMOS_KEY", "").strip()

    if not endpoint or not key:
        raise RuntimeError("COSMOS_ENDPOINT and COSMOS_KEY are required")

    client = CosmosClient(endpoint, credential=key)
    database = client.get_database_client(
        os.getenv("COSMOS_DATABASE", "vrent")
    )
    return database.get_container_client(
        os.getenv(name_env, default_name)
    )


def _vault():
    return integrations._cosmos_container()


def _customers():
    return _container("COSMOS_CUSTOMERS_CONTAINER", "customers")


def _sales():
    return _container("COSMOS_SALES_CONTAINER", "sales")


def _campaigns():
    return _container("COSMOS_CAMPAIGNS_CONTAINER", "campaigns")


def _sends():
    return _container("COSMOS_SENDS_CONTAINER", "sends")


def _audit():
    return _container("COSMOS_AUDIT_CONTAINER", "audit")


def _query(container, query, parameters=None, limit=500):
    rows = container.query_items(
        query=query,
        parameters=parameters or [],
        enable_cross_partition_query=True,
    )
    return list(rows)[:limit]


# -------------------------
# AUDIT
# Container partition key: /actor
# -------------------------

def audit(actor, action, token=None, details=None):
    actor = str(actor or "system")
    document = {
        "id": str(uuid.uuid4()),
        "actor": actor,
        "action": str(action),
        "token": token,
        "details": details or {},
        "created_at": _now(),
    }

    _audit().create_item(document)
    return document["id"]


def audit_rows():
    return _query(
        _audit(),
        "SELECT * FROM c ORDER BY c.created_at DESC",
        limit=200,
    )


# -------------------------
# VENDOR IDENTITY
# -------------------------

def get_vendor_by_identity(tenant_id, oid):
    return integrations.get_vendor_by_identity(tenant_id, oid)


# -------------------------
# TOKEN VAULT
# Container partition key: /vendor_id
# -------------------------

def save_vault(record):
    document = dict(record)
    document["id"] = str(document["token"])

    _vault().upsert_item(document)

    audit(
        record["vendor_id"],
        "token_created",
        record["token"],
    )

    return document


def get_vault(token, vendor_id=None):
    if not token or not vendor_id:
        return None

    return integrations.get_vault_cosmos(token, vendor_id)


def get_vault_by_token(token):
    """Cross-partition lookup for authorized employee operations."""
    if not token:
        return None

    rows = _query(
        _vault(),
        "SELECT TOP 1 * FROM c WHERE c.token = @token",
        [{"name": "@token", "value": str(token)}],
        limit=1,
    )

    return rows[0] if rows else None


def find_fingerprint(vendor, fingerprint):
    return integrations.find_fingerprint_cosmos(
        vendor,
        fingerprint,
    )


def all_vault():
    return integrations.list_vault_cosmos(limit=1000)


def set_consent(token, yes, vendor_id=None):
    if not vendor_id:
        raise ValueError("vendor_id is required")

    record = get_vault(token, vendor_id)

    if not record:
        raise ValueError("Vault record not found")

    record["consent"] = bool(yes)
    save_vault(record)

    audit(
        "employee",
        "consent_updated",
        token,
        {"consent": bool(yes)},
    )


# -------------------------
# CUSTOMER PROFILES
# Container partition key: /vendor_id
# -------------------------

def add_customer(vendor, email, name, token):
    """Encrypt customer contact details before writing to Cosmos DB."""

    profile = {
        "token": str(token),
        "email": str(email or ""),
        "display_name": str(name or ""),
    }

    encrypted_profile = crypto.encrypt_profile(profile)

    document = {
        "id": str(uuid.uuid4()),
        "vendor_id": str(vendor),
        "token": str(token),
        **encrypted_profile,
        "created_at": _now(),
    }

    _customers().upsert_item(document)

    audit(
        vendor,
        "customer_created",
        token,
        {"customer_id": document["id"]},
    )

    return document["id"]


# -------------------------
# SALES
# Container partition key: /vendor_id
# -------------------------

def add_sale(record):
    document = {
        "id": str(uuid.uuid4()),
        "vendor_id": str(record["vendor_id"]),
        "token": str(record["token"]),
        "store": record.get("store", "Vendor"),
        "product": record.get("product", "Item"),
        "qty": int(record["qty"]),
        "unit_price": float(record["unit_price"]),
        "total": float(record["total"]),
        "created_at": _now(),
    }

    _sales().create_item(document)

    audit(
        document["vendor_id"],
        "sale_created",
        document["token"],
        {
            "sale_id": document["id"],
            "total": document["total"],
        },
    )

    return document["id"]


def sales(vendor_id=None):
    if vendor_id:
        return list(
            _sales().query_items(
                query=(
                    "SELECT * FROM c "
                    "WHERE c.vendor_id = @vendor_id "
                    "ORDER BY c.created_at DESC"
                ),
                parameters=[
                    {"name": "@vendor_id", "value": vendor_id}
                ],
                partition_key=vendor_id,
            )
        )

    return _query(
        _sales(),
        "SELECT * FROM c ORDER BY c.created_at DESC",
        limit=1000,
    )


# -------------------------
# DASHBOARD
# -------------------------

def dashboard():
    vault_records = all_vault()
    sale_records = sales()
    campaign_records = campaigns()

    return {
        "tokens": len(vault_records),
        "consented": sum(
            1 for record in vault_records
            if record.get("consent")
        ),
        "sales": len(sale_records),
        "revenue": sum(
            float(record.get("total", 0))
            for record in sale_records
        ),
        "campaigns": len(campaign_records),
    }


# -------------------------
# CAMPAIGNS
# Container partition key: /id
# -------------------------

def create_campaign(record):
    campaign_id = str(uuid.uuid4())

    document = {
        "id": campaign_id,
        "name": record["name"],
        "basis": record["basis"],
        "rule": record["rule"],
        "threshold": float(record["threshold"]),
        "offer": record["offer"],
        "channel": record["channel"],
        "status": "processing",
        "sent_count": 0,
        "created_at": _now(),
    }

    _campaigns().create_item(document)
    return campaign_id


def campaigns():
    return _query(
        _campaigns(),
        "SELECT * FROM c ORDER BY c.created_at DESC",
        limit=500,
    )


def finish_campaign(campaign_id, count):
    container = _campaigns()

    document = container.read_item(
        item=str(campaign_id),
        partition_key=str(campaign_id),
    )

    document["status"] = "completed"
    document["sent_count"] = int(count)

    container.replace_item(
        item=str(campaign_id),
        body=document,
    )


# -------------------------
# CAMPAIGN ELIGIBILITY
# -------------------------

def eligible(basis, rule, threshold):
    sale_records = sales()
    vault_records = all_vault()

    totals = {}

    for record in sale_records:
        token = record.get("token")

        if not token:
            continue

        item = totals.setdefault(
            token,
            {"total": 0.0, "maxbill": 0.0},
        )

        amount = float(record.get("total", 0))
        item["total"] += amount
        item["maxbill"] = max(item["maxbill"], amount)

    consent_by_token = {
        record.get("token"): bool(record.get("consent"))
        for record in vault_records
    }

    eligible_records = []

    for token, values in totals.items():
        amount = (
            values["maxbill"]
            if basis == "single"
            else values["total"]
        )

        if rule == "eq":
            matched = amount == threshold
        elif rule == "ge":
            matched = amount >= threshold
        else:
            matched = amount > threshold

        if matched and consent_by_token.get(token, False):
            eligible_records.append({
                "token": token,
                "spend": values["total"],
                "basis_amount": amount,
            })

    return eligible_records


# -------------------------
# CAMPAIGN SEND HISTORY
# Container partition key: /vendor_id
# -------------------------

def add_send(campaign_id, token, status="mock_sent"):
    vault_record = get_vault_by_token(token)

    if not vault_record:
        raise ValueError("Vault record not found")

    vendor_id = vault_record.get("vendor_id")

    if not vendor_id:
        raise ValueError("Vault record has no vendor_id")

    document = {
        "id": str(uuid.uuid4()),
        "campaign_id": str(campaign_id),
        "vendor_id": str(vendor_id),
        "token": str(token),
        "status": str(status),
        "destination_masked": "",
        "created_at": _now(),
    }

    try:
        _sends().create_item(document)
        return True
    except Exception as exc:
        if getattr(exc, "status_code", None) == 409:
            return False
        raise


def send_history():
    sends = _query(
        _sends(),
        "SELECT * FROM c ORDER BY c.created_at DESC",
        limit=500,
    )

    campaign_names = {
        str(record["id"]): record.get("name", "")
        for record in campaigns()
    }

    for record in sends:
        record["name"] = campaign_names.get(
            str(record.get("campaign_id")),
            "",
        )

    return sends[:200]
