# Vrent APIM backend API contract

APIM gateway: `https://trent-apim-v.azure-api.net`
API suffix: `vrent`
Backend app: `https://vrent-7405605138253641.1.azure.databricksapps.com`

Import `apim/openapi-vrent.json`. Vendor API operations are `/api/v1/health`, `/api/v1/tokenize`, `/api/v1/detokenize`, `/api/v1/token/{token}`, `/api/v1/sale`, `/api/v1/ingestion`.

APIM must validate vendor JWT (issuer, audience, expiry and app role), map the validated identity to a stable vendor ID, overwrite untrusted identity headers, add the backend shared secret, obtain a Databricks OAuth M2M token using a service principal with `CAN USE` on the Vrent App, then forward the request to the Databricks App API.

Never forward a caller-supplied `X-Vrent-Vendor`, `X-Vrent-Backend-Secret`, or Databricks Authorization header. Never log PII, token plaintext, access tokens, wrapped DEKs or credentials.
