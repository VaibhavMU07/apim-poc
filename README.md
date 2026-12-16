# PeopleCore — App Service ready starter

## Architecture
Public browser -> APIM -> Azure App Service (Flask) -> Managed HSM and Databricks Delta.

The code is portable: develop on Ubuntu and deploy the same Flask/Gunicorn app to Azure App Service Linux.

## Local setup
1. `cp .env.example .env`
2. Generate secrets:
   - `python -c "import secrets; print(secrets.token_hex(32))"` for FLASK_SECRET_KEY.
   - `python -c "import secrets; print(secrets.token_hex(32))"` for EMAIL_LOOKUP_KEY.
   - `python -c "import os,base64; print(base64.b64encode(os.urandom(32)).decode())"` for LOCAL_DEV_WRAP_KEY.
3. Install: `python -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt`
4. Set local Databricks workspace host, SQL warehouse HTTP path, OAuth M2M service principal client ID/secret and table name.
5. Run SQL in `sql/create_peoplecore_table.sql`.
6. Run: `gunicorn --bind 0.0.0.0:8000 server:app`
7. Browse `/register`.

## Azure App Service
- Create Linux App Service with a supported Python runtime.
- Deploy this repository or ZIP.
- Set startup command to `bash startup.sh` or `gunicorn --bind 0.0.0.0:8000 --workers 2 --timeout 120 server:app`.
- Configure all environment variables in App Service Configuration, not in source code.
- Enable system-assigned Managed Identity.
- Configure `MANAGED_HSM_URL` and `MANAGED_HSM_KEY_NAME`; set `LOCAL_DEV_CRYPTO=false`; remove `LOCAL_DEV_WRAP_KEY`.
- Assign the App Service identity the required Managed HSM Crypto User permissions for the KEK.
- Configure HTTPS and set `SESSION_COOKIE_SECURE=true`.

## Databricks authentication
This starter uses Databricks OAuth M2M via the documented Databricks SDK `Config` and `oauth_service_principal` credential provider for the SQL connector. Configure a Databricks service principal and store its OAuth secret in App Service Configuration or Key Vault. This is separate from Azure Managed Identity used for HSM. Do not assume App Service Managed Identity automatically authenticates to Databricks SQL.

## APIM
Import/register the PeopleCore API operations, configure App Service as backend, attach `apim/policy.xml` at the API scope and replace the placeholders. Ensure APIM forwards cookies and Set-Cookie headers for the Flask session. Configure the frontend to use the APIM public base URL if the browser calls APIs directly. The current server-rendered pages use same-origin form posts; when APIM fronts the whole site, route all paths including `/login`, `/register`, `/dashboard`, `/auth/*`, `/api/*`, `/static/*` and `/health`.

## Security and production gaps
This is a starter, not a production-certified identity platform. Before public launch add email verification, password reset, login rate limiting and lockout, bot protection, account uniqueness with transactional guarantees, audit logging, backups, monitoring, privacy/retention policy, key rotation and security testing. Delta is analytical storage and is not an ideal transactional user-account database at high concurrency. For robust production identity registration, consider Azure SQL/PostgreSQL for account/auth metadata and Delta for encrypted application records. Never log plaintext profile data, passwords, or DEKs.
