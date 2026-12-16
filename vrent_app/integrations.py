import os, json, logging
from functools import lru_cache

log = logging.getLogger(__name__)

def hsm_wrap_dek(dek: bytes) -> bytes:
    key_id = os.getenv("HSM_KEY_ID")
    if not key_id:
        from cryptography.hazmat.primitives.keywrap import aes_key_wrap
        from .crypto_local import dev_kek
        return aes_key_wrap(dev_kek(), dek)
    from azure.identity import DefaultAzureCredential
    from azure.keyvault.keys.crypto import CryptographyClient, KeyWrapAlgorithm
    client = CryptographyClient(key_id, DefaultAzureCredential())
    return client.wrap_key(KeyWrapAlgorithm.a256kw, dek).encrypted_key

def hsm_unwrap_dek(wrapped: bytes) -> bytes:
    key_id = os.getenv("HSM_KEY_ID")
    if not key_id:
        from cryptography.hazmat.primitives.keywrap import aes_key_unwrap
        from .crypto_local import dev_kek
        return aes_key_unwrap(dev_kek(), wrapped)
    from azure.identity import DefaultAzureCredential
    from azure.keyvault.keys.crypto import CryptographyClient, KeyWrapAlgorithm
    client = CryptographyClient(key_id, DefaultAzureCredential())
    return client.unwrap_key(KeyWrapAlgorithm.a256kw, wrapped).key

def persist_vault(record):
    endpoint, key = os.getenv("COSMOS_ENDPOINT"), os.getenv("COSMOS_KEY")
    if not endpoint or not key:
        return False
    from azure.cosmos import CosmosClient
    client = CosmosClient(endpoint, credential=key)
    db = client.create_database_if_not_exists(os.getenv("COSMOS_DATABASE", "vrent"))
    container = db.create_container_if_not_exists(
        id=os.getenv("COSMOS_CONTAINER", "token-vault"),
        partition_key="/vendor_id", offer_throughput=400)
    container.upsert_item(record)
    return True

def publish_event(event_type, data):
    conn, name = os.getenv("EVENTHUB_CONNECTION_STRING"), os.getenv("EVENTHUB_NAME")
    if not conn or not name:
        return False
    from azure.eventhub import EventHubProducerClient, EventData
    producer = EventHubProducerClient.from_connection_string(conn, eventhub_name=name)
    try:
        batch = producer.create_batch()
        batch.add(EventData(json.dumps({"event_type": event_type, **data})))
        producer.send_batch(batch)
    finally:
        producer.close()
    return True

def submit_databricks_job(job_id, params):
    host, token = os.getenv("DATABRICKS_HOST"), os.getenv("DATABRICKS_TOKEN")
    if not host or not token or not job_id:
        return {"submitted": False, "mode": "local-lab", "message": "Databricks Job is not configured"}
    from databricks.sdk import WorkspaceClient
    w = WorkspaceClient(host=host, token=token)
    run = w.jobs.run_now(job_id=int(job_id), notebook_params={k: str(v) for k,v in params.items()})
    return {"submitted": True, "run_id": run.run_id, "mode": "databricks"}

def send_notification(channel, destination, message):
    # Explicitly mock unless a real provider is configured.
    if channel == "email" and os.getenv("SMTP_HOST"):
        import smtplib
        from email.message import EmailMessage
        msg = EmailMessage()
        msg["Subject"] = "Vrent campaign"
        msg["From"] = os.getenv("SMTP_FROM")
        msg["To"] = destination
        msg.set_content(message)
        with smtplib.SMTP(os.getenv("SMTP_HOST"), int(os.getenv("SMTP_PORT", "587"))) as s:
            s.starttls()
            s.login(os.getenv("SMTP_USER"), os.getenv("SMTP_PASSWORD"))
            s.send_message(msg)
        return "sent"
    if channel == "whatsapp" and os.getenv("WHATSAPP_TOKEN") and os.getenv("WHATSAPP_PHONE_NUMBER_ID"):
        import requests
        url = f"https://graph.facebook.com/v20.0/{os.getenv('WHATSAPP_PHONE_NUMBER_ID')}/messages"
        r = requests.post(url, headers={"Authorization": f"Bearer {os.getenv('WHATSAPP_TOKEN')}"},
            json={"messaging_product":"whatsapp","to":destination,"type":"text","text":{"body":message}}, timeout=20)
        r.raise_for_status()
        return "sent"
    return "mock_sent"
