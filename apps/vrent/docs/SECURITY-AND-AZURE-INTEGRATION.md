# Vrent security and Azure integration notes

## Cryptography
- Each token record uses a fresh 256-bit DEK and AES-256-GCM with a 96-bit nonce.
- The token ID is authenticated additional data (AAD), binding ciphertext to its token.
- Managed HSM key `vrent-dek-key` wraps each DEK with RSA-OAEP-256.
- The exact HSM key ID/version is stored with the record so old records can be unwrapped after key rotation (provided the old key version is retained/enabled).
- `FINGERPRINT_HMAC_KEY` is separate from the Flask session key and must remain stable to preserve duplicate detection.
- The HSM never receives raw customer values; the backend performs AES-GCM encryption/decryption.
- Local development uses a separate AES-GCM KEK and must never be used for Azure customer data.

## Identity and trust boundaries
- APIM validates vendor JWT issuer, audience, expiry and app role.
- APIM maps the validated identity to a stable vendor ID and overwrites `X-Vrent-Vendor` and `X-Vrent-Backend-Secret`.
- Flask Azure mode rejects API requests without the backend shared secret.
- APIM obtains a separate Databricks OAuth M2M token using a Databricks service principal with `CAN USE` on the Vrent App. An Entra token is not forwarded directly to Databricks Apps.
- Employee and vendor OIDC use separate Entra app registrations. Employee app roles are `Vrent.Employee` and `Vrent.Admin` by default.
- Databricks Apps still requires platform-level user authentication for browser access; the in-app OIDC routes do not make the app anonymously public.

## Data handling
- Cosmos DB database `vrent`, container `token-vault`, partition key `/vendor_id` is the authoritative token vault in Azure mode.
- Only encrypted ciphertext, wrapped DEK, nonce, key version, HMAC fingerprint and consent metadata are stored in Cosmos.
- Redis caches encrypted records/metadata only. Never cache plaintext PII, DEKs or KEKs.
- Event Hubs events are metadata-only. Never publish raw PII, access tokens, keys or ciphertext material.
- Spark notebooks accept tokenized-only datasets. HSM unwrap and detokenization stay in the backend.
- Current sales, campaign, audit and customer workflow helper tables remain SQLite for this POC and are not durable across app replacement/redeploy. Provision and implement a persistent operations store before production.
- Raw email/display name fields from the demo vendor form are not retained by this version; a separate encrypted/consented contact store is required before real notification delivery.

## Network and permissions
- HSM app identity needs Managed HSM Local RBAC key read/wrap/unwrap rights and network reachability.
- Cosmos account key is currently used through a Databricks secret resource. Entra RBAC is a preferred follow-on hardening task.
- Redis is Central India on TLS port 10000; confirm firewall/private endpoint routing from the Databricks App runtime.
- Event Hubs needs Send permission and network reachability.
- Databricks App service principal needs permissions to run the configured Jobs and access approved Unity Catalog/ADLS resources.
- APIM backend service principal needs `CAN USE` on the Databricks App.

## Production hardening still required
- Persistent sales/campaign/audit store; durable audit trail and retention controls.
- Stronger detokenization authorization (purpose allow-list, approvals/step-up, policy checks).
- Idempotency keys for tokenization/sales/job submission.
- Key rotation and rewrap runbook, HSM backup/recovery and disaster recovery tests.
- Private network connectivity and least-privilege managed identity/RBAC where supported.
- Vendor claim mapping, app roles, tenant policies and end-to-end auth testing.
- Redaction of PII and secrets from APIM, app, Event Hubs and Databricks logs.
- Security review, privacy assessment and production operational monitoring.
