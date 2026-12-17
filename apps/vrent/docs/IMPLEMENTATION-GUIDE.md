# Vrent v3 Azure integration and deployment guide

This is an integration-ready POC package, not a claim that the Azure resources have already been connected or tested. Replace every `REPLACE_*` value and complete the permission/network prerequisites below.

## Existing resources supplied

- Databricks workspace: `https://adb-7405605138253641.1.azuredatabricks.net`
- Databricks App: `https://vrent-7405605138253641.1.azure.databricksapps.com`
- APIM gateway: `https://trent-apim-v.azure-api.net`
- Managed HSM: `hsm-poc-v1`, key `vrent-dek-key`
- Cosmos DB account: `https://test-nosql-vdb.documents.azure.com:443/`, database `vrent`, container `token-vault`
- Event Hubs namespace: `event-hub-poc-v`, Event Hub `eh-poc-events`
- Redis: `redis-hsm-datasec-lab.centralindia.redis.azure.net:10000`, TLS required, password/access key required

## Important architecture constraint: Databricks Apps access

Databricks Apps are not anonymous public web hosts. Direct browser users must be authenticated to the Databricks account and granted app access; external collaborators need to be onboarded/federated into that account. Creating a separate vendor Entra app registration does not remove this platform gate. This package supports vendor APIs through APIM using vendor JWT validation and a separate Databricks service-principal M2M token for APIM-to-App calls. External vendors can consume those APIs without receiving Databricks workspace accounts. If vendors must use the Flask HTML portal itself, they must be onboarded to the Databricks account and granted `CAN USE`, or the UI must be hosted outside Databricks (which is outside the current keep-it-in-Databricks requirement).

Databricks documentation: https://learn.microsoft.com/en-us/azure/databricks/dev-tools/databricks-apps/permissions and https://learn.microsoft.com/en-us/azure/databricks/dev-tools/databricks-apps/connect-local

## Step 1 — Preserve current deployment

1. Commit or download a backup of current `dev` branch.
2. Do not change or rebuild the Ubuntu VM deployment.
3. Upload the contents of this ZIP's `vrent/` folder to the GitHub repository folder `apps/vrent/` on branch `dev`.
4. Confirm `server.py`, `app.yaml`, `requirements.txt`, `vrent_app/`, `templates/`, `static/`, `jobs/`, `apim/` exist in that folder.

## Step 2 — Create/attach Databricks App secret resources

Keep existing resources already attached:
- `azure-tenant-id`
- `azure-client-id`
- `azure-client-secret`
- `cosmos-uri`
- `cosmos-key`

Add these resources (secret values, not literal strings in `app.yaml`):
- `flask-secret` — long random Flask session secret (32+ random bytes)
- `fingerprint-hmac-key` — separate long random HMAC key; do not reuse Flask secret
- `apim-backend-secret` — long random shared secret APIM injects to backend
- `redis-password` — Redis access key/password
- `eventhub-connection-string` — Event Hubs SAS connection string with Send-only rights if possible
- `employee-client-secret` — secret for employee Entra app registration
- `vendor-client-secret` — secret for vendor identity app registration

The three `azure-*` resources must refer to the `vrent-hsm-access` Entra app registration (or another dedicated service principal) that has Managed HSM local RBAC crypto permissions. Do not confuse this with the Databricks App's own generated service principal.

If resource keys are named differently in your Databricks App, update the matching `valueFrom` values in `app.yaml`.

## Step 3 — Managed HSM

1. HSM URL: `https://hsm-poc-v1.managedhsm.azure.net/`.
2. Confirm key `vrent-dek-key` exists, is enabled, and is an RSA-HSM key compatible with RSA-OAEP-256.
3. Assign the HSM access service principal the least-privilege Managed HSM Local RBAC role that permits key read and wrap/unwrap crypto operations (commonly `Managed HSM Crypto User`) at the required key scope.
4. Verify the HSM has not been deleted and retain the key/version for as long as encrypted records depend on it.
5. Do not enable `LOCAL_DEV_CRYPTO` in Azure.

## Step 4 — Cosmos DB

1. Confirm database `vrent` and container `token-vault` already exist.
2. Confirm container partition key is exactly `/vendor_id`. The application uses `id = token` and `vendor_id` as partition key.
3. Confirm `cosmos-uri` is the endpoint and `cosmos-key` is a valid account key (or replace the adapter with an approved Entra RBAC implementation).
4. The app writes token vault documents to Cosmos as the source of truth in `VR_MODE=azure`.
5. Current sales, campaign, customer, send-history and audit helper tables still use SQLite. Databricks App local disk is not a durable production database. For a persistent full application, create an additional Cosmos container named `vrent-operations` with partition key `/scope` and migrate those operational tables before production. This package deliberately does not silently create that extra container.

## Step 5 — Redis

1. Obtain the Redis access key/password from the Redis resource; never paste it into source.
2. Add it as Databricks App resource `redis-password`.
3. Confirm network connectivity from Databricks Apps to Central India endpoint and port 10000. Cross-region access can add latency and may be blocked by firewall/private networking.
4. `REDIS_ENABLED=true`; TLS is enabled. The cache stores encrypted token records/metadata only, never plaintext mobile numbers or DEKs.
5. If network/firewall is not ready, set `REDIS_ENABLED=false` until connectivity is approved. Tokenization continues without cache.

## Step 6 — Event Hubs

1. Create/use a SAS policy with Send permission for the namespace or `eh-poc-events`.
2. Put the connection string in the `eventhub-connection-string` app resource.
3. Confirm Event Hub name is `eh-poc-events`.
4. Events contain metadata only (vendor ID, token ID, job ID, counts). Never publish mobile numbers, plaintext, wrapped keys or secrets.

## Step 7 — Databricks Jobs

1. Sync the notebooks in `jobs/` into a Databricks Git folder or workspace folder.
2. Create four Jobs using `jobs/job-definitions/README.md`.
3. Give the Databricks App's generated service principal permission to run the jobs.
4. Set the resulting job IDs in `app.yaml`: `DATABRICKS_INGEST_JOB_ID`, `DATABRICKS_CAMPAIGN_JOB_ID`, `DATABRICKS_EXPORT_JOB_ID`.
5. Give each job's run-as identity only required Unity Catalog/ADLS permissions.
6. Notebook inputs must be tokenized-only. The backend must tokenize raw CSV data before staging it for Spark. Do not send raw PII or DEKs to notebooks.

The Databricks SDK uses the app's injected `DATABRICKS_CLIENT_ID` and `DATABRICKS_CLIENT_SECRET` for app service-principal authentication; no PAT is required in the app.

## Step 8 — Entra registrations

### Employee app registration
- Configure Web redirect URI exactly: `https://vrent-7405605138253641.1.azure.databricksapps.com/auth/employee/callback`.
- Create app roles `Vrent.Employee` and `Vrent.Admin` and assign them to employee users/groups.
- Add client ID, tenant ID and secret to `app.yaml` / app resource.
- Ensure the employee app registration uses the tenant where employee accounts live.

### Vendor app registration
- Configure the authority for your External ID tenant/user flow. Put the exact authority URL in `VENDOR_AUTHORITY`.
- Configure redirect URI exactly: `https://vrent-7405605138253641.1.azure.databricksapps.com/auth/vendor/callback` if using the in-app vendor portal.
- For API access, expose an API audience and app role `Vrent.VendorApi`; client applications must be assigned this role and obtain access tokens for that API audience.
- Configure a stable `extension_vendorId` claim in the access token, or replace the APIM claim mapping with a mapping from authenticated client IDs to vendor IDs. Do not trust a vendor ID supplied in request JSON or headers.

The app's OIDC portal routes are only reachable after the Databricks App platform access gate. They do not make the app anonymously public.

## Step 9 — APIM

1. Import `apim/openapi-vrent.json` into APIM `trent-apim-v`; API suffix should be `vrent`.
2. Replace the `REPLACE_*` values in the OpenAPI security definition.
3. Create APIM Named Values (mark secrets secret):
   - `vrent-backend-secret`
   - `databricks-apim-client-id`
   - `databricks-apim-client-secret`
4. Provision a Databricks service principal (or a supported service principal identity) for APIM M2M. Give it `CAN USE` on the Vrent App. Store its OAuth client ID/secret as APIM Named Values, not Databricks App secrets.
5. Apply `apim/policies/vendor-api-policy.xml` at the API or operation level after replacing tenant, audience and claim names.
6. The policy validates the vendor JWT, rate-limits by vendor, overwrites caller-supplied identity/backend-secret headers, gets a Databricks OAuth M2M token, and calls the Databricks App API.
7. Test the Databricks M2M token call independently before enabling the full policy. Databricks Apps API token auth requires the caller to have `CAN USE` on the app.
8. Ensure APIM's outbound network can reach `adb-7405605138253641.1.azuredatabricks.net` and the `*.databricksapps.com` endpoint.

## Step 10 — Deploy and test

1. Deploy the Databricks App from Git branch `dev`.
2. Check `/health` for process status and configured integration indicators. This is not a substitute for live permission tests.
3. Use `apim/test-requests.http` from an HTTP client after APIM is configured.
4. Test invalid JWT, missing vendor claim, spoofed identity header, vendor A vs vendor B token, consent denied, HSM unwrap, Cosmos persistence, Redis ping, Event Hubs send, Databricks job run.
5. Never use real customer data in initial POC tests.

## POC readiness boundaries

- HSM key access depends on Managed HSM local RBAC and network access.
- Cosmos uses the supplied token-vault container. Partition key mismatch will cause failures.
- Redis is in a different region/resource group; verify firewall/private network and TLS.
- Event Hubs requires a Send SAS policy or Entra role and network reachability.
- Databricks Jobs require Job IDs, job permissions, workspace network reachability and valid notebook/table paths.
- APIM requires correct JWT issuer/audience/claims and a Databricks M2M principal with app access.
- Production detokenization needs stronger purpose authorization, audit durability, privacy review, consent policy and controlled contact-resolution workflows.
