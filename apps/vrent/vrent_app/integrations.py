"""Azure service adapters. All credentials are read from environment/App resources."""
import os, json, logging, time
from functools import lru_cache
log = logging.getLogger(__name__)


@lru_cache(maxsize=1)
def _cosmos_container():
    from azure.cosmos import CosmosClient

    endpoint = os.environ["COSMOS_ENDPOINT"]
    credential = os.getenv("COSMOS_KEY")

    if not credential:
        raise RuntimeError(
            "COSMOS_KEY is not configured; use a secret resource or configure supported Entra RBAC"
        )

    client = CosmosClient(endpoint, credential=credential)
    db = client.get_database_client(
        os.getenv("COSMOS_DATABASE", "vrent")
    )
    return db.get_container_client(
        os.getenv("COSMOS_CONTAINER", "token-vault")
    )


@lru_cache(maxsize=1)
def _vendor_container():
    from azure.cosmos import CosmosClient

    endpoint = os.environ["COSMOS_ENDPOINT"]
    credential = os.getenv("COSMOS_KEY")

    if not credential:
        raise RuntimeError("COSMOS_KEY is not configured")

    client = CosmosClient(endpoint, credential=credential)
    db = client.get_database_client(
        os.getenv("COSMOS_DATABASE", "vrent")
    )
    return db.get_container_client(
        os.getenv("COSMOS_VENDOR_CONTAINER", "vendors")
    )


def get_vendor_by_identity(tenant_id, oid):
    query = """
        SELECT TOP 1 * FROM c
        WHERE c.tenant_id = @tenant_id
        AND c.oid = @oid
        AND c.active = true
    """

    rows = list(
        _vendor_container().query_items(
            query=query,
            parameters=[
                {"name": "@tenant_id", "value": tenant_id},
                {"name": "@oid", "value": oid}
            ],
            enable_cross_partition_query=True
        )
    )

    return rows[0] if rows else None



# Additional Cosmos containers created for the Vrent business records.
def _container(name_env, default_name):
    from azure.cosmos import CosmosClient
    endpoint = os.environ["COSMOS_ENDPOINT"]
    credential = os.getenv("COSMOS_KEY")
    if not credential:
        raise RuntimeError("COSMOS_KEY is not configured")
    client = CosmosClient(endpoint, credential=credential)
    db = client.get_database_client(os.getenv("COSMOS_DATABASE", "vrent"))
    return db.get_container_client(os.getenv(name_env, default_name))


def _sales_container(): return _container("COSMOS_SALES_CONTAINER", "sales")
def _campaigns_container(): return _container("COSMOS_CAMPAIGNS_CONTAINER", "campaigns")
def _sends_container(): return _container("COSMOS_SENDS_CONTAINER", "sends")
def _audit_container(): return _container("COSMOS_AUDIT_CONTAINER", "audit")

def _is_not_found(exc): return getattr(exc, "status_code", None) == 404

def save_sale(record):
    doc = dict(record); doc["id"] = str(doc["id"]); doc.setdefault("created_at", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    _sales_container().upsert_item(doc)
    return True

def list_sales(vendor_id=None, limit=500):
    limit = max(1, min(int(limit), 1000))
    if vendor_id:
        query = f"SELECT TOP {limit} * FROM c WHERE c.vendor_id = @v ORDER BY c.created_at DESC"
        params = [{"name": "@v", "value": vendor_id}]
        rows = _sales_container().query_items(query=query, parameters=params, partition_key=vendor_id)
    else:
        query = f"SELECT TOP {limit} * FROM c ORDER BY c.created_at DESC"
        rows = _sales_container().query_items(query=query, enable_cross_partition_query=True)
    return list(rows)

def save_campaign(record):
    doc = dict(record); doc["id"] = str(doc["id"]); doc.setdefault("created_at", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    _campaigns_container().upsert_item(doc)
    return True

def get_campaign(campaign_id):
    try: return _campaigns_container().read_item(item=str(campaign_id), partition_key=str(campaign_id))
    except Exception as exc:
        if _is_not_found(exc): return None
        raise

def list_campaigns(limit=500):
    limit = max(1, min(int(limit), 1000))
    return list(_campaigns_container().query_items(
        query=f"SELECT TOP {limit} * FROM c ORDER BY c.created_at DESC",
        enable_cross_partition_query=True))

def add_send_record(record):
    doc = dict(record); doc["id"] = str(doc["id"]); doc.setdefault("created_at", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    try:
        _sends_container().create_item(doc)
        return True
    except Exception as exc:
        if getattr(exc, "status_code", None) == 409: return False
        raise

def list_sends(limit=500):
    limit = max(1, min(int(limit), 1000))
    return list(_sends_container().query_items(
        query=f"SELECT TOP {limit} * FROM c ORDER BY c.created_at DESC",
        enable_cross_partition_query=True))

def audit_record(record):
    doc = dict(record); doc["id"] = str(doc["id"]); doc.setdefault("created_at", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    _audit_container().upsert_item(doc)
    return True

def list_audit(limit=200):
    limit = max(1, min(int(limit), 1000))
    return list(_audit_container().query_items(
        query=f"SELECT TOP {limit} * FROM c ORDER BY c.created_at DESC",
        enable_cross_partition_query=True))

def persist_vault(record):
    # Existing container is expected: database=vrent, container=token-vault, partition key=/vendor_id.
    doc = dict(record); doc["id"] = doc["token"]
    _cosmos_container().upsert_item(doc)
    return True

def get_vault_cosmos(token, vendor_id):
    try: return _cosmos_container().read_item(item=token, partition_key=vendor_id)
    except Exception as exc:
        # 404 is returned as None; re-raise service/auth/network errors.
        if getattr(exc, "status_code", None) == 404: return None
        raise

def find_fingerprint_cosmos(vendor_id, fingerprint):
    query = "SELECT TOP 1 * FROM c WHERE c.vendor_id = @v AND c.fingerprint = @f"
    rows = list(_cosmos_container().query_items(query=query, parameters=[{"name":"@v","value":vendor_id},{"name":"@f","value":fingerprint}], partition_key=vendor_id))
    return rows[0] if rows else None

def list_vault_cosmos(limit=500):
    query = f"SELECT TOP {max(1, min(int(limit), 1000))} * FROM c ORDER BY c.created_at DESC"
    return list(_cosmos_container().query_items(query=query, enable_cross_partition_query=True))

@lru_cache(maxsize=1)
def _redis():
    import redis
    url = os.getenv("REDIS_URL")
    if url:
        return redis.Redis.from_url(url, decode_responses=True, socket_connect_timeout=5, socket_timeout=5)
    host, password = os.getenv("REDIS_HOST"), os.getenv("REDIS_PASSWORD")
    if not host or not password: raise RuntimeError("Set REDIS_URL or REDIS_HOST and REDIS_PASSWORD")
    return redis.Redis(host=host, port=int(os.getenv("REDIS_PORT", "10000")), password=password,
                       ssl=os.getenv("REDIS_SSL", "true").lower()=="true", decode_responses=True,
                       socket_connect_timeout=5, socket_timeout=5)

def cache_get(key):
    if os.getenv("REDIS_ENABLED", "false").lower() != "true": return None
    try:
        raw = _redis().get("vrent:"+key)
        return json.loads(raw) if raw else None
    except Exception: log.exception("Redis cache read failed"); return None

def cache_set(key, value, ttl=None):
    if os.getenv("REDIS_ENABLED", "false").lower() != "true": return False
    try:
        _redis().setex("vrent:"+key, int(ttl or os.getenv("REDIS_TTL_SECONDS", "120")), json.dumps(value))
        return True
    except Exception: log.exception("Redis cache write failed"); return False

def redis_ping():
    if os.getenv("REDIS_ENABLED", "false").lower() != "true": return {"configured":False,"ok":False,"reason":"disabled"}
    try: return {"configured":True,"ok":bool(_redis().ping())}
    except Exception as e: return {"configured":True,"ok":False,"reason":type(e).__name__}

def publish_event(event_type, data):
    event = {"event_type":event_type, "occurred_at":time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()), **data}
    conn, name = os.getenv("EVENTHUB_CONNECTION_STRING"), os.getenv("EVENTHUB_NAME", "eh-poc-events")
    if conn:
        from azure.eventhub import EventHubProducerClient, EventData
        producer = EventHubProducerClient.from_connection_string(conn, eventhub_name=name)
    else:
        fqns, namespace = os.getenv("EVENTHUB_FULLY_QUALIFIED_NAMESPACE"), os.getenv("EVENTHUB_NAME", "eh-poc-events")
        if not fqns: return False
        from azure.identity import DefaultAzureCredential
        from azure.eventhub import EventHubProducerClient, EventData
        producer = EventHubProducerClient(fully_qualified_namespace=fqns, eventhub_name=namespace, credential=DefaultAzureCredential())
    try:
        batch=producer.create_batch(); batch.add(EventData(json.dumps(event))); producer.send_batch(batch); return True
    finally: producer.close()

def submit_databricks_job(job_id, params):
    if not job_id or not str(job_id).isdigit(): return {"submitted":False,"reason":"job_id_not_configured"}
    from databricks.sdk import WorkspaceClient
    # Databricks Apps injects DATABRICKS_CLIENT_ID/SECRET for app service-principal auth.
    w=WorkspaceClient()
    run=w.jobs.run_now(job_id=int(job_id), notebook_params={k:str(v) for k,v in params.items() if v is not None})
    return {"submitted":True,"run_id":run.run_id,"job_id":int(job_id)}

def send_notification(channel, destination, message):
    if channel == "email" and os.getenv("SMTP_HOST"):
        import smtplib
        from email.message import EmailMessage
        msg=EmailMessage(); msg["Subject"]="Vrent campaign"; msg["From"]=os.environ["SMTP_FROM"]; msg["To"]=destination; msg.set_content(message)
        with smtplib.SMTP(os.getenv("SMTP_HOST"),int(os.getenv("SMTP_PORT","587"))) as s:
            s.starttls(); s.login(os.getenv("SMTP_USER"),os.getenv("SMTP_PASSWORD")); s.send_message(msg)
        return "sent"
    if channel == "whatsapp" and os.getenv("WHATSAPP_TOKEN") and os.getenv("WHATSAPP_PHONE_NUMBER_ID"):
        import requests
        url=f"https://graph.facebook.com/{os.getenv('WHATSAPP_API_VERSION','v21.0')}/{os.getenv('WHATSAPP_PHONE_NUMBER_ID')}/messages"
        r=requests.post(url,headers={"Authorization":f"Bearer {os.getenv('WHATSAPP_TOKEN')}"},json={"messaging_product":"whatsapp","to":destination,"type":"text","text":{"body":message}},timeout=20); r.raise_for_status(); return "sent"
    return "mock_sent"

def integration_status():
    return {"cosmos_configured":bool(os.getenv("COSMOS_ENDPOINT") and os.getenv("COSMOS_KEY")),
            "hsm_configured":bool(os.getenv("MANAGED_HSM_URL") and os.getenv("MANAGED_HSM_KEY_NAME")),
            "redis":redis_ping(),"eventhub_configured":bool(os.getenv("EVENTHUB_CONNECTION_STRING") or os.getenv("EVENTHUB_FULLY_QUALIFIED_NAMESPACE")),
            "databricks_jobs_configured":bool(os.getenv("DATABRICKS_INGEST_JOB_ID") or os.getenv("DATABRICKS_CAMPAIGN_JOB_ID"))}
