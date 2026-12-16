# APIM configuration requirements

1. Expose `/api/v1/tokenize`, `/api/v1/detokenize`, `/api/v1/sale`, `/api/v1/ingestion`.
2. Validate vendor OAuth2 client-credentials tokens or JWTs at APIM.
3. Map the validated client/application identity to a stable `vendor_id`.
4. Remove inbound `X-Vrent-Vendor` and `X-Vrent-Backend-Secret` headers supplied by callers.
5. Inject trusted `X-Vrent-Vendor` and `X-Vrent-Backend-Secret` headers from APIM policy/Key Vault.
6. Backend validates the shared secret and vendor identity. Rotate the shared secret.
7. Apply per-vendor rate limits, quotas, IP restrictions where appropriate, request size limits and schema validation.
8. Do not expose employee routes to vendors. Employee app access must use Entra ID and app roles.
9. Configure APIM backend to reach the Databricks App through the approved private connectivity design.
10. Enable diagnostics without logging authorization headers, mobile numbers, tokens plus plaintext, or request bodies containing PII.

The current local development mode bypasses APIM checks. Set `VR_MODE=azure` only after APIM policies and backend secret are configured.
