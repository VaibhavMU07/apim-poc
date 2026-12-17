
"""Vrent Azure integrations.
Cosmos DB is the authoritative persistence layer.
Managed HSM, Event Hubs, Redis and Databricks Jobs are optional integrations.
"""

import os
import json
import logging
import time
from functools import lru_cache

log = logging.getLogger(__name__)


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


@lru_cache(maxsize=1)
def _cosmos_database():
    from azure.cosmos import CosmosClient

    endpoint = os.getenv("COSMOS_ENDPOINT", "").strip()
    key = os.getenv("COSMOS_KEY", "").strip()

    if not endpoint or not key:
        raise RuntimeError(
            "COSMOS_ENDPOINT and COSMOS_KEY must be configured"
        )

    client = CosmosClient(endpoint, credential=key)

    return client.get_database_client(
        os.getenv("COSMOS_DATABASE", "vrent")
    )


def _container(name_env, default_name):
    name = os.getenv(name_env, default_name).strip()

    if not name:
        raise RuntimeError(f"{name_env} is not configured")

    return _cosmos_database().get_container_client(name)


@lru_cache(maxsize=1)
def _cosmos_container():
    return _container("COSMOS_CONTAINER", "token-vault")


@lru_cache(maxsize=1)
def _vendor_container():
    return _container("COSMOS_VENDOR_CONTAINER", "vendors")


def _sales_container():
    return _container("COSMOS_SALES_CONTAINER", "sales")


def _campaigns_container():
    return _container("COSMOS_CAMPAIGNS_CONTAINER", "campaigns")


def _sends_container():
    return _container("COSMOS_SENDS_CONTAINER", "sends")


def _audit_container():
    return _container("COSMOS_AUDIT_CONTAINER", "audit")


def _is_not_found(exc):
    return getattr(exc, "status_code", None) == 404


# --------------------------------------------------
# VENDOR IDENTITY
# --------------------------------------------------

def get_vendor_by_identity(tenant_id, oid):
    if not tenant_id or not oid:
        return None

    query = """
        SELECT TOP 1 *
        FROM c
        WHERE c.tenant_id = @tenant_id
          AND c.oid = @oid
          AND c.active = true
    """

    rows = _vendor_container().query_items(
        query=query,
        parameters=[
            {"name": "@tenant_id", "value": tenant_id},
            {"name": "@oid", "value": oid},
        ],
        enable_cross_partition_query=True,
    )

    return next(iter(rows), None)


# --------------------------------------------------
# TOKEN VAULT
# Container: token-vault
# Partition key: /vendor_id
# --------------------------------------------------

def persist_vault(record):
    document = dict(record)
    document["id"] = str(document["token"])

    _cosmos_container().upsert_item(document)
    return True


def get_vault_cosmos(token, vendor_id):
    if not token or not vendor_id:
        return None

    try:
        return _cosmos_container().read_item(
            item=str(token),
            partition_key=str(vendor_id),
        )
    except Exception as exc:
        if _is_not_found(exc):
            return None
        raise


def find_fingerprint_cosmos(vendor_id, fingerprint):
    query = """
        SELECT TOP 1 *
        FROM c
        WHERE c.vendor_id = @vendor_id
          AND c.fingerprint = @fingerprint
    """

    rows = _cosmos_container().query_items(
        query=query,
        parameters=[
            {"name": "@vendor_id", "value": vendor_id},
            {"name": "@fingerprint", "value": fingerprint},
        ],
        partition_key=vendor_id,
    )

    return next(iter(rows), None)


def list_vault_cosmos(limit=500):
    limit = max(1, min(int(limit), 1000))

    query = (
        f"SELECT TOP {limit} * FROM c "
        "ORDER BY c.created_at DESC"
    )

    return list(
        _cosmos_container().query_items(
            query=query,
            enable_cross_partition_query=True,
        )
    )


# --------------------------------------------------
# SALES
# Container partition key: /vendor_id
# --------------------------------------------------

def save_sale(record):
    document = dict(record)
    document["id"] = str(document.get("id") or __import__("uuid").uuid4())
    document.setdefault("created_at", _now())

    _sales_container().upsert_item(document)
    return True


def list_sales(vendor_id=None, limit=500):
    limit = max(1, min(int(limit), 1000))

    if vendor_id:
        query = (
            f"SELECT TOP {limit} * FROM c "
            "WHERE c.vendor_id = @vendor_id "
            "ORDER BY c.created_at DESC"
        )

        rows = _sales_container().query_items(
            query=query,
            parameters=[
                {"name": "@vendor_id", "value": vendor_id}
            ],
            partition_key=vendor_id,
        )

        return list(rows)

    query = (
        f"SELECT TOP {limit} * FROM c "
        "ORDER BY c.created_at DESC"
    )

    return list(
        _sales_container().query_items(
            query=query,
            enable_cross_partition_query=True,
        )
    )


# --------------------------------------------------
# CAMPAIGNS
# Container partition key: /id
# --------------------------------------------------

def save_campaign(record):
    document = dict(record)
    document["id"] = str(document["id"])
    document.setdefault("created_at", _now())

    _campaigns_container().upsert_item(document)
    return True


def get_campaign(campaign_id):
    try:
        return _campaigns_container().read_item(
            item=str(campaign_id),
            partition_key=str(campaign_id),
        )
    except Exception as exc:
        if _is_not_found(exc):
            return None
        raise


def list_campaigns(limit=500):
    limit = max(1, min(int(limit), 1000))

    return list(
        _campaigns_container().query_items(
            query=(
                f"SELECT TOP {limit} * FROM c "
                "ORDER BY c.created_at DESC"
            ),
            enable_cross_partition_query=True,
        )
    )


# --------------------------------------------------
# CAMPAIGN SENDS
# Container partition key: /vendor_id
# --------------------------------------------------

def add_send_record(record):
    document = dict(record)
    document["id"] = str(document["id"])
    document.setdefault("created_at", _now())

    try:
        _sends_container().create_item(document)
        return True
    except Exception as exc:
        if getattr(exc, "status_code", None) == 409:
            return False
        raise


def list_sends(limit=500):
    limit = max(1, min(int(limit), 1000))

    return list(
        _sends_container().query_items(
            query=(
                f"SELECT TOP {limit} * FROM c "
                "ORDER BY c.created_at DESC"
            ),
            enable_cross_partition_query=True,
        )
    )


# --------------------------------------------------
# AUDIT
# Container partition key: /actor
# --------------------------------------------------

def audit_record(record):
    document = dict(record)
    document["id"] = str(document["id"])
    document.setdefault("created_at", _now())

    _audit_container().upsert_item(document)
    return True


def list_audit(limit=200):
    limit = max(1, min(int(limit), 1000))

    return list(
        _audit_container().query_items(
            query=(
                f"SELECT TOP {limit} * FROM c "
                "ORDER BY c.created_at DESC"
            ),
            enable_cross_partition_query=True,
        )
    )


# --------------------------------------------------
# REDIS CACHE
# Disabled unless REDIS_ENABLED=true
# --------------------------------------------------

@lru_cache(maxsize=1)
def _redis():
    import redis

    url = os.getenv("REDIS_URL")

    if url:
        return redis.Redis.from_url(
            url,
            decode_responses=True,
            socket_connect_timeout=5,
            socket_timeout=5,
        )

    host = os.getenv("REDIS_HOST")
    password = os.getenv("REDIS_PASSWORD")

    if not host or not password:
        raise RuntimeError(
            "Configure REDIS_URL or REDIS_HOST and REDIS_PASSWORD"
        )

    return redis.Redis(
        host=host,
        port=int(os.getenv("REDIS_PORT", "10000")),
        password=password,
        ssl=os.getenv("REDIS_SSL", "true").lower() == "true",
        decode_responses=True,
        socket_connect_timeout=5,
        socket_timeout=5,
    )


def cache_get(key):
    if os.getenv("REDIS_ENABLED", "false").lower() != "true":
        return None

    try:
        value = _redis().get("vrent:" + key)
        return json.loads(value) if value else None
    except Exception:
        log.exception("Redis cache read failed")
        return None


def cache_set(key, value, ttl=None):
    if os.getenv("REDIS_ENABLED", "false").lower() != "true":
        return False

    try:
        seconds = int(
            ttl or os.getenv("REDIS_TTL_SECONDS", "120")
        )

        _redis().setex(
            "vrent:" + key,
            seconds,
            json.dumps(value),
        )

        return True
    except Exception:
        log.exception("Redis cache write failed")
        return False


def redis_ping():
    if os.getenv("REDIS_ENABLED", "false").lower() != "true":
        return {
            "configured": False,
            "ok": False,
            "reason": "disabled",
        }

    try:
        return {
            "configured": True,
            "ok": bool(_redis().ping()),
        }
    except Exception as exc:
        return {
            "configured": True,
            "ok": False,
            "reason": type(exc).__name__,
        }


# --------------------------------------------------
# EVENT HUBS
# --------------------------------------------------

def publish_event(event_type, data):
    event = {
        "event_type": event_type,
        "occurred_at": _now(),
        **data,
    }

    connection_string = os.getenv("EVENTHUB_CONNECTION_STRING")
    event_hub_name = os.getenv("EVENTHUB_NAME", "eh-poc-events")

    if connection_string:
        from azure.eventhub import (
            EventHubProducerClient,
            EventData,
        )

        producer = EventHubProducerClient.from_connection_string(
            connection_string,
            eventhub_name=event_hub_name,
        )
    else:
        namespace = os.getenv(
            "EVENTHUB_FULLY_QUALIFIED_NAMESPACE"
        )

        if not namespace:
            return False

        from azure.identity import DefaultAzureCredential
        from azure.eventhub import (
            EventHubProducerClient,
            EventData,
        )

        producer = EventHubProducerClient(
            fully_qualified_namespace=namespace,
            eventhub_name=event_hub_name,
            credential=DefaultAzureCredential(),
        )

    try:
        batch = producer.create_batch()
        batch.add(EventData(json.dumps(event)))
        producer.send_batch(batch)
        return True
    finally:
        producer.close()


# --------------------------------------------------
# DATABRICKS JOBS
# --------------------------------------------------

def submit_databricks_job(job_id, params):
    if not job_id or not str(job_id).isdigit():
        return {
            "submitted": False,
            "reason": "job_id_not_configured",
        }

    from databricks.sdk import WorkspaceClient

    workspace = WorkspaceClient()

    run = workspace.jobs.run_now(
        job_id=int(job_id),
        notebook_params={
            key: str(value)
            for key, value in params.items()
            if value is not None
        },
    )

    return {
        "submitted": True,
        "run_id": run.run_id,
        "job_id": int(job_id),
    }


# --------------------------------------------------
# NOTIFICATION PROVIDERS
# --------------------------------------------------

def send_notification(channel, destination, message):
    if channel == "email" and os.getenv("SMTP_HOST"):
        import smtplib
        from email.message import EmailMessage

        email = EmailMessage()
        email["Subject"] = "Vrent campaign"
        email["From"] = os.environ["SMTP_FROM"]
        email["To"] = destination
        email.set_content(message)

        with smtplib.SMTP(
            os.getenv("SMTP_HOST"),
            int(os.getenv("SMTP_PORT", "587")),
        ) as server:
            server.starttls()
            server.login(
                os.getenv("SMTP_USER"),
                os.getenv("SMTP_PASSWORD"),
            )
            server.send_message(email)

        return "sent"

    if (
        channel == "whatsapp"
        and os.getenv("WHATSAPP_TOKEN")
        and os.getenv("WHATSAPP_PHONE_NUMBER_ID")
    ):
        import requests

        api_version = os.getenv(
            "WHATSAPP_API_VERSION",
            "v21.0",
        )

        url = (
            f"https://graph.facebook.com/{api_version}/"
            f"{os.getenv('WHATSAPP_PHONE_NUMBER_ID')}/messages"
        )

        response = requests.post(
            url,
            headers={
                "Authorization": (
                    f"Bearer {os.getenv('WHATSAPP_TOKEN')}"
                )
            },
            json={
                "messaging_product": "whatsapp",
                "to": destination,
                "type": "text",
                "text": {"body": message},
            },
            timeout=20,
        )

        response.raise_for_status()
        return "sent"

    return "mock_sent"


# --------------------------------------------------
# INTEGRATION STATUS
# --------------------------------------------------

def integration_status():
    return {
        "cosmos_configured": bool(
            os.getenv("COSMOS_ENDPOINT")
            and os.getenv("COSMOS_KEY")
        ),
        "hsm_configured": bool(
            os.getenv("MANAGED_HSM_URL")
            and os.getenv("MANAGED_HSM_KEY_NAME")
        ),
        "redis": redis_ping(),
        "eventhub_configured": bool(
            os.getenv("EVENTHUB_CONNECTION_STRING")
            or os.getenv("EVENTHUB_FULLY_QUALIFIED_NAMESPACE")
        ),
        "databricks_jobs_configured": bool(
            os.getenv("DATABRICKS_INGEST_JOB_ID")
            or os.getenv("DATABRICKS_CAMPAIGN_JOB_ID")
        ),
    }
