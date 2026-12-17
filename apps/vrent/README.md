# Vrent Platform — Azure Databricks Apps + APIM POC

This repository package preserves the existing Flask UI and adds integration adapters for Azure Managed HSM, Cosmos DB, Redis, Event Hubs, Databricks Jobs, Entra OIDC and Azure API Management.

## Azure resources configured in this package

| Service | Existing resource |
|---|---|
| Databricks workspace | `adb-7405605138253641` |
| Databricks App | `vrent` |
| APIM | `trent-apim-v` |
| Managed HSM | `hsm-poc-v1` / `vrent-dek-key` |
| Cosmos DB | `vrent` / `token-vault` |
| Event Hubs | `event-hub-poc-v` / `eh-poc-events` |
| Redis | `redis-hsm-datasec-lab` / Central India / TLS 10000 |

## Included

- Existing Flask portal templates and styles
- Vendor API routes: health, tokenize, detokenize, token metadata, sale and ingestion
- AES-256-GCM envelope encryption with per-record DEK and Managed HSM RSA-OAEP-256 wrap/unwrap
- Cosmos DB token-vault persistence (authoritative in `VR_MODE=azure`)
- Optional Redis TLS cache (encrypted metadata only)
- Event Hubs metadata event publishing
- Databricks Jobs SDK integration using Databricks App service-principal identity (no PAT in app config)
- Separate employee and vendor OIDC route scaffolding
- OpenAPI document, APIM policy template, APIM negative/positive test requests and POC scenarios
- Four Databricks notebook job templates

## Before deploying

Read `docs/IMPLEMENTATION-GUIDE.md` first. This package contains placeholders for values that only exist in your tenant (app IDs, tenant IDs, secrets, Job IDs, APIM Named Values and vendor claim). Do not deploy the Azure configuration unchanged while `REPLACE_*` placeholders remain.

## Important limitations

1. Databricks Apps are not anonymous public websites. External vendors can call APIM APIs using OAuth tokens without a Databricks user account, but users who open the Databricks-hosted HTML portal must be provisioned into the Databricks account and granted app access. See `docs/IMPLEMENTATION-GUIDE.md`.
2. Cosmos `token-vault` is the authoritative token store in Azure mode. Sales, campaign, audit and customer workflow helper tables remain SQLite in this POC and are not durable across app replacement/redeploy. A second Cosmos operations container is required before production.
3. Redis and Event Hubs are optional adapters; they need valid secrets, permissions and network access.
4. Notebook jobs process tokenized data only. Raw PII and DEKs must never be sent to Spark or Event Hubs.
5. Entra OIDC code is configuration scaffolding; exact authorities, app roles, claims, redirect URIs and tenant policies must be configured and tested.
6. This is a POC integration baseline, not a production certification or security review.

## Local development

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Set `VR_MODE=dev`, `LOCAL_DEV_CRYPTO=true`, `LOCAL_DEV_WRAP_KEY` to a base64-encoded random 32-byte key, and `FINGERPRINT_HMAC_KEY` to a random development value. Never use these local keys for Azure data.

Run:

```bash
gunicorn --workers 2 --bind 127.0.0.1:8000 server:app
```

## Main routes

- `/` public landing page
- `/vendor/login`, `/vendor` vendor portal (local demo mode only unless Databricks user access is provisioned)
- `/auth/vendor/login` and callback — vendor OIDC scaffolding
- `/employee`, `/employee/dashboard` employee portal
- `/auth/employee/login` and callback — employee OIDC
- `/vault`, `/sales`, `/campaigns`, `/audit` employee-only pages
- `/api/v1/health`
- `/api/v1/tokenize`
- `/api/v1/detokenize`
- `/api/v1/token/{token}`
- `/api/v1/sale`
- `/api/v1/ingestion`

See `apim/` for OpenAPI, policy template and test requests. See `jobs/` for Databricks notebook jobs.
