# Vrent Azure integration and security checklist

## Data path
Vendor -> APIM OAuth/JWT validation -> Databricks App API -> tokenization service -> Cosmos DB token vault.
Databricks Jobs process bulk ingestion and tokenized analytics. HSM wraps/un-wraps per-record DEKs. Redis is an optional cache only. Event Hubs carries metadata events only.

## Crypto
- AES-256-GCM encrypts each customer identifier using a fresh random 256-bit DEK and 96-bit nonce.
- Token is authenticated additional data.
- Managed HSM KEK wraps the DEK with A256KW. Configure an existing compatible HSM key and grant the app managed identity crypto wrap/unwrap permissions.
- The HSM never receives raw customer data; the backend decrypts after unwrap.
- The sample local KEK/HMAC keys are development-only. Use a dedicated HSM-protected HMAC key/approved cryptographic service in production.
- Use a separate HSM signing key for export signatures.
- Do not pass plaintext DEKs or raw PII into Spark notebooks, Event Hubs, logs or Redis.

## Cosmos DB
Set COSMOS_ENDPOINT and COSMOS_KEY. The sample writes a vault document to Cosmos when configured and also retains a local SQLite lab copy. Before production, make Cosmos the authoritative store, implement point reads/upserts and partition-aware queries, private endpoint and RBAC/managed identity.

## Databricks
Configure DATABRICKS_HOST, DATABRICKS_TOKEN or workload identity, and the three Job IDs. The notebook files are starter notebooks: complete the secure service invocation, Unity Catalog table definitions, schemas, retries, idempotency and job permissions before production.

## Redis
REDIS_URL is reserved for ephemeral cache/job state. Do not cache plaintext PII, DEKs or KEKs. Redis is not required for initial lab functionality.

## Event Hubs
Configure EVENTHUB_CONNECTION_STRING and EVENTHUB_NAME. Publish metadata-only events (vendor ID, token ID, job ID, timestamps). Never publish mobile numbers, documents, ciphertext keys or credentials.

## Employee identity
Local demo login is enabled only when VR_MODE=dev. Configure Entra OIDC, app roles and group claims before enabling employee portal in Azure. The employee routes must be protected by Entra ID at ingress and backend.

## Campaign channels
Mock delivery is the default. Email requires SMTP configuration. WhatsApp requires Meta WhatsApp Cloud API credentials, opt-in, approved templates where required, recipient resolution and provider compliance. The current demo campaign intentionally does not decrypt contact data for sending; implement an audited, consent-checked contact-resolution service before enabling real delivery.
